"""Offline private CA and enrollment for the Compose companion.

Only the certificate container writes configuration volumes. No network,
Docker API, host installation, or firewall access. Named volumes are managed
by the trusted Docker administrator; never mount them in unrelated services.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid

import certificates as certs
import stage

READY = Path('/tmp/flightwall-ready')
CHECK_INTERVAL = 3600
ROOT_UID = 0
ROTATION_CHALLENGE = 'rotation-challenge.json'
ROTATION_RECEIPT = 'rotation-attestation.json'
CHALLENGE_NS = 30_000_000_000
RECEIPT_MAX_AGE_NS = 15_000_000_000
HA_EVIDENCE_DOMAIN = b'FlightWall HA CA rotation acknowledgment v1\x00'
HA_REGISTRATION_DOMAIN = b'FlightWall HA identity registration v1\x00'
ED25519_PUBLIC_DER_PREFIX = bytes.fromhex('302a300506032b6570032100')


def configuration(env):
    return stage.network_settings(
        env['FLIGHTWALL_INTERFACE'], env['FLIGHTWALL_DEVICE_IP'],
        env['FLIGHTWALL_LISTENER_IP'], env['FLIGHTWALL_CONTROL_IP'],
        int(env.get('FLIGHTWALL_DEVICE_PORT', '18080')),
        int(env.get('FLIGHTWALL_CONTROL_PORT', '18081')),
    )


def json_bytes(value):
    return (json.dumps(value, indent=2) + '\n').encode()


def directory(path, mode):
    info = path.lstat()
    stage.require(stat.S_ISDIR(info.st_mode) and info.st_uid == ROOT_UID and
                  info.st_gid == ROOT_UID and not info.st_mode & 0o022,
                  'unsafe volume directory')
    path.chmod(mode)


def file_bytes(path, mode, owner=None, limit=32768):
    owner = ROOT_UID if owner is None else owner
    info = path.lstat()
    stage.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                  (info.st_uid, info.st_gid) == (owner, owner) and
                  stat.S_IMODE(info.st_mode) == mode,
                  'unsafe persistent file')
    return stage.read_file(path, limit)


def remove_pending(path):
    # Only dedicated writer-owned scratch paths, never published material.
    if path.exists() or path.is_symlink():
        info = path.lstat()
        stage.require(stat.S_ISDIR(info.st_mode) and info.st_uid == ROOT_UID and
                      info.st_gid == ROOT_UID and not info.st_mode & 0o022,
                      'unexpected transaction directory')
        shutil.rmtree(path)
        certs.fsync_directory(path.parent)


def sync_files(path):
    for child in path.iterdir():
        if child.is_dir():
            sync_files(child)
        else:
            fd = os.open(child, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    certs.fsync_directory(path)


def atomic_file(path, data, mode, owner=None):
    """Immutable published config. Interrupted writes can be safely retried."""
    owner = ROOT_UID if owner is None else owner
    if path.exists() or path.is_symlink():
        stage.require(file_bytes(path, mode, owner) == data,
                      'persistent configuration differs; refusing to replace it')
        return
    pending = path.with_name('.' + path.name + '.pending')
    if pending.exists() or pending.is_symlink():
        info = pending.lstat()
        stage.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                      info.st_uid in (ROOT_UID, owner), 'unsafe pending file')
        pending.unlink()
    stage.write(pending, data, mode)
    os.chown(pending, owner, owner)
    fd = os.open(pending, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    os.rename(pending, path)
    certs.fsync_directory(path.parent)


@contextmanager
def locked(pki):
    fd = os.open(pki / '.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        stage.require(stat.S_ISREG(info.st_mode) and info.st_uid == ROOT_UID and
                      info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600,
                      'invalid certificate lock')
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def verify_pair(cert, key, ca, address=None, *, check_time=True):
    no_time = () if check_time else ('-no_check_time',)
    extra = ('-check_ss_sig',) if address is None else (
        '-purpose', 'sslserver', '-verify_ip', address)
    stage.openssl('verify', *no_time, *extra, '-CAfile', ca, cert)
    stage.require(stage.openssl('x509', '-in', cert, '-pubkey', '-noout') ==
                  stage.openssl('pkey', '-in', key, '-passin', 'pass:', '-pubout'),
                  'certificate/private key mismatch')


def create_authority(pki, bridge, routing, state, network, label, source):
    authority = pki / 'installation'
    pending = pki / '.installation-pending'
    if authority.exists() or authority.is_symlink():
        stage.require(source is None, 'migration only allowed into empty volumes')
        directory(authority, 0o700)
        remove_pending(pending)
        return authority
    stage.require(all(not any(p.iterdir()) for p in (bridge, routing, state)),
                  'missing authority with existing data; restore volume backup')
    remove_pending(pending)
    pending.mkdir(mode=0o700)
    if source is None:
        identity = stage.enrollment(str(uuid.uuid4()), label, secrets.token_urlsafe(32))
        stage.generate_ca(pending)
    else:
        # Only the RC1 staged format, not arbitrary lab files. Preserve CA,
        # display identity and token. No source writes or owner table takeover.
        data, old_network = certs.read_snapshot(source, Path('/var/lib/flightwall-display'))
        stage.require(old_network == network and 'state/owner-id' not in data,
                      'migration requires matching, unused staged configuration')
        certs.verify_pki(source, network, check_time=False)
        old = stage.strict_json(data['bridge/bridge.json'])
        identity = stage.enrollment(old['display_id'], old['label'],
                                    data['bridge/token'].decode('ascii').strip())
        for name, mode in [('ca.key', 0o600), ('ca.pem', 0o444)]:
            stage.write(pending / name, data['pki/' + name], mode)
    stage.write(pending / 'identity.json', json_bytes({
        'display_id': identity[0], 'label': identity[1], 'token': identity[2],
        'network': network,
    }), 0o600)
    sync_files(pending)
    os.rename(pending, authority)
    certs.fsync_directory(pki)
    return authority


def _available_leaf_days(ca):
    """Return a leaf lifetime bounded by the current CA's remaining validity."""
    output = stage.openssl('x509', '-in', ca, '-noout', '-enddate').decode('ascii').strip()
    stage.require(output.startswith('notAfter='), 'invalid CA expiration')
    expiry = datetime.strptime(output.removeprefix('notAfter='), '%b %d %H:%M:%S %Y %Z')
    remaining = int(expiry.replace(tzinfo=timezone.utc).timestamp() - time.time())
    return min(365, max(0, (remaining - certs.DAY) // certs.DAY))


def leaf(bridge, authority, network, *, force=False):
    active = bridge / 'tls'
    pending = bridge / '.tls-pending'
    ca = authority / 'ca.pem'
    days = _available_leaf_days(ca)
    # Both paths share a volume; never mount the individual TLS files.
    # If interrupted before or after exchange, the active path is either
    # absent (first boot) or a complete generation. Validate before cleanup.
    if active.exists() or active.is_symlink():
        directory(active, 0o755)
        file_bytes(active / 'cert.pem', 0o444)
        file_bytes(active / 'key.pem', 0o600, stage.BRIDGE_UID)
        verify_pair(active / 'cert.pem', active / 'key.pem', ca,
                    network['control'], check_time=False)
        renewal_threshold = min(30, max(0, days - 1)) * certs.DAY
        if not force and certs.valid_for(active / 'cert.pem', renewal_threshold):
            remove_pending(pending)
            return
    stage.require(days >= 1, 'CA validity is too short for a replacement leaf')
    remove_pending(pending)
    pending.mkdir(mode=0o700)
    # OpenSSL work files stay in a separate private scratch directory. The
    # complete candidate generation is published with an atomic exchange.
    work = pending / 'work'
    work.mkdir(mode=0o700)
    candidate = pending / 'tls'
    candidate.mkdir()
    candidate.chmod(0o755)
    stage.generate_leaf(authority, candidate, network['control'], work=work, days=days)
    os.chown(candidate / 'key.pem', stage.BRIDGE_UID, stage.BRIDGE_UID)
    verify_pair(candidate / 'cert.pem', candidate / 'key.pem', ca, network['control'])
    sync_files(candidate)
    certs.fsync_directory(pending)
    certs.fsync_directory(bridge)
    if active.exists():
        certs.exchange(active, candidate)
    else:
        os.rename(candidate, active)
    certs.fsync_directory(bridge)
    certs.fsync_directory(pending)
    remove_pending(pending)
    print('Server leaf generated or renewed; enrollment and CA unchanged.', flush=True)


def prepare_rotation(pki, bridge, routing, network, *, resume_overlap=False, for_abort=False,
                     resume_switch=False, validate_only=False):
    """Prepare a private candidate without changing any active trust or keys.

    The caller holds the certificate lock. This is an internal building block;
    it does not publish the candidate, update HA trust, or switch the bridge.
    """
    def check_directory(path, mode):
        info = path.lstat()
        stage.require(stat.S_ISDIR(info.st_mode) and
                      (info.st_uid, info.st_gid) == (ROOT_UID, ROOT_UID) and
                      stat.S_IMODE(info.st_mode) == mode,
                      'unsafe rotation directory')

    for path, mode in ((pki, 0o700), (bridge, 0o755), (routing, 0o700)):
        check_directory(path, mode)
    authority = pki / 'installation'
    check_directory(authority, 0o700)
    identity = stage.strict_json(file_bytes(authority / 'identity.json', 0o600))
    stage.require(identity['network'] == network, 'network settings changed')
    display_id, label, token = stage.enrollment(
        identity['display_id'], identity['label'], identity['token'])
    expected_token = (token + '\n').encode()
    stage.require(file_bytes(bridge / 'token', 0o600, stage.BRIDGE_UID) == expected_token and
                  file_bytes(routing / 'token', 0o600) == expected_token,
                  'enrollment copies differ')
    bridge_config = dict(display_id=display_id, label=label, device_source=network['device'],
                         device_bind=network['listener'], control_bind=network['control'],
                         device_port=network['device_port'], control_port=network['control_port'],
                         token_file='/config/token', tls_cert='/config/tls/cert.pem',
                         tls_key='/config/tls/key.pem', tls_ca='/config/ca.pem')
    routing_config = dict(**network, display_id=display_id, api_hostname=stage.API_HOST,
                          ca_file='/config/ca.pem', token_file='/config/token')
    stage.require(file_bytes(bridge / 'bridge.json', 0o444) == json_bytes(bridge_config) and
                  file_bytes(routing / 'routing.json', 0o600) == json_bytes(routing_config),
                  'service configuration differs')
    active = file_bytes(authority / 'ca.pem', 0o444)
    if for_abort:
        stage.openssl('verify', '-no_check_time', '-check_ss_sig',
                      '-CAfile', authority / 'ca.pem', authority / 'ca.pem')
    else:
        file_bytes(authority / 'ca.key', 0o600)
        verify_pair(authority / 'ca.pem', authority / 'ca.key', authority / 'ca.pem')
    copies = [file_bytes(path / 'ca.pem', 0o444) for path in (bridge, routing)]
    check_directory(bridge / 'tls', 0o755)
    file_bytes(bridge / 'tls/cert.pem', 0o444)
    file_bytes(bridge / 'tls/key.pem', 0o600, stage.BRIDGE_UID)
    if resume_switch:
        stage.require(resume_overlap and for_abort and
                      ((pki / 'rotation-candidate' / 'switch.json').is_file() or
                       (pki / 'rotation-candidate' / 'switch-rollback.json').is_file()),
                      'leaf switch journal required')
    else:
        verify_pair(bridge / 'tls/cert.pem', bridge / 'tls/key.pem',
                    authority / 'ca.pem', network['control'], check_time=not for_abort)
    metadata = json_bytes({'active_ca_sha256': hashlib.sha256(active).hexdigest(),
                           'display_id': identity['display_id'],
                           'control': network['control']})
    candidate = pki / 'rotation-candidate'
    pending = pki / '.rotation-candidate-pending'

    def require_distinct_ca(path):
        stage.require(stage.openssl('x509', '-in', path, '-outform', 'DER') !=
                      stage.openssl('x509', '-in', authority / 'ca.pem', '-outform', 'DER'),
                      'rotation candidate matches active CA')

    if candidate.exists() or candidate.is_symlink():
        check_directory(candidate, 0o700)
        stage.require(file_bytes(candidate / 'binding.json', 0o600) == metadata,
                      'rotation candidate belongs to another installation')
        file_bytes(candidate / 'ca.pem', 0o444)
        if for_abort:
            stage.openssl('verify', '-no_check_time', '-check_ss_sig',
                          '-CAfile', candidate / 'ca.pem', candidate / 'ca.pem')
        else:
            file_bytes(candidate / 'ca.key', 0o600)
            file_bytes(candidate / 'cert.pem', 0o444)
            file_bytes(candidate / 'key.pem', 0o600)
            verify_pair(candidate / 'ca.pem', candidate / 'ca.key', candidate / 'ca.pem')
            verify_pair(candidate / 'cert.pem', candidate / 'key.pem', candidate / 'ca.pem',
                        network['control'])
        require_distinct_ca(candidate / 'ca.pem')
        new_ca = file_bytes(candidate / 'ca.pem', 0o444)
        accepted = (active, active + new_ca) if resume_overlap else (active,)
        stage.require(all(copy in accepted for copy in copies), 'active CA copies differ')
        if not validate_only:
            remove_pending(pending)
        return active, new_ca
    stage.require(not validate_only and not resume_overlap and not for_abort and
                  all(copy == active for copy in copies),
                  'active CA copies differ')
    remove_pending(pending)
    pending.mkdir(mode=0o700)
    work = pending / 'work'
    work.mkdir(mode=0o700)
    stage.generate_ca(pending)
    stage.generate_leaf(pending, pending, network['control'], work=work)
    work.rmdir()
    stage.write(pending / 'binding.json', metadata, 0o600)
    verify_pair(pending / 'ca.pem', pending / 'ca.key', pending / 'ca.pem')
    verify_pair(pending / 'cert.pem', pending / 'key.pem', pending / 'ca.pem',
                network['control'])
    require_distinct_ca(pending / 'ca.pem')
    sync_files(pending)
    os.rename(pending, candidate)
    certs.fsync_directory(pki)
    return active, file_bytes(candidate / 'ca.pem', 0o444)


def _replace_overlap(path, previous, replacement):
    """Publish only an expected trust transition on this one volume."""
    pending = path.with_name('.' + path.name + '.rotation-pending')
    current = file_bytes(path, 0o444)
    stage.require(current in (previous, replacement), 'unexpected CA generation')
    if pending.exists() or pending.is_symlink():
        info = pending.lstat()
        stage.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                      (info.st_uid, info.st_gid) == (ROOT_UID, ROOT_UID) and
                      not stat.S_IMODE(info.st_mode) & ~0o444,
                      'unsafe rotation pending file')
        pending.unlink()
        certs.fsync_directory(path.parent)
    if current == replacement:
        return
    stage.write(pending, replacement, 0o444)
    fd = os.open(pending, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(pending, path)
    certs.fsync_directory(path.parent)


def install_rotation_overlap(pki, bridge, routing, network):
    """Install old+new trust, resuming an interrupted operation under the lock.

    This does not switch the server leaf or claim that HA adopted new trust.
    """
    marker = pki / 'rotation-candidate' / 'overlap.json'
    rollback = pki / 'rotation-candidate' / 'rollback.json'
    switching = pki / 'rotation-candidate' / 'switch.json'
    switch_rollback = pki / 'rotation-candidate' / 'switch-rollback.json'
    stage.require(not any(path.exists() or path.is_symlink()
                          for path in (rollback, switching, switch_rollback)),
                  'another rotation transition is in progress')
    resume = marker.exists() or marker.is_symlink()
    old, new = prepare_rotation(pki, bridge, routing, network, resume_overlap=resume)
    expected = json_bytes({'old_ca_sha256': hashlib.sha256(old).hexdigest(),
                           'new_ca_sha256': hashlib.sha256(new).hexdigest()})
    # Journal is durable before either independently mounted volume changes.
    atomic_file(marker, expected, 0o600)
    for path in (bridge, routing):
        _replace_overlap(path / 'ca.pem', old, old + new)
    return old + new


def abort_rotation_overlap(pki, bridge, routing, network):
    """Restore old-only trust without changing the leaf or deleting the CA.

    The rollback marker is written before either trust copy changes. Both
    markers are bound to the exact validated old and candidate roots.
    """
    candidate = pki / 'rotation-candidate'
    switching = candidate / 'switch.json'
    overlap = candidate / 'overlap.json'
    rollback = candidate / 'rollback.json'
    stage.require(not (switching.exists() or switching.is_symlink()),
                  'leaf switch must be resolved before trust rollback')
    stage.require(overlap.exists() or overlap.is_symlink() or
                  rollback.exists() or rollback.is_symlink(),
                  'no rotation overlap to abort')
    old, new = prepare_rotation(pki, bridge, routing, network,
                                resume_overlap=True, for_abort=True)
    expected = json_bytes({'old_ca_sha256': hashlib.sha256(old).hexdigest(),
                           'new_ca_sha256': hashlib.sha256(new).hexdigest()})
    if overlap.exists() or overlap.is_symlink():
        stage.require(file_bytes(overlap, 0o600) == expected, 'invalid overlap journal')
    atomic_file(rollback, expected, 0o600)
    for path in (bridge, routing):
        _replace_overlap(path / 'ca.pem', old + new, old)
    if overlap.exists() or overlap.is_symlink():
        stage.require(file_bytes(overlap, 0o600) == expected, 'invalid overlap journal')
        overlap.unlink()
        certs.fsync_directory(candidate)
    stage.require(file_bytes(rollback, 0o600) == expected, 'invalid rollback journal')
    rollback.unlink()
    certs.fsync_directory(candidate)
    return old


def discard_aborted_rotation(pki, bridge, routing, network):
    """Discard only an inactive, installation-bound candidate under the lock.

    This internal primitive does not abort an overlap or switch, and never
    changes the active CA or leaf. The candidate is atomically moved to the
    existing generation scratch path so an interrupted deletion can be
    cleaned by the next prepare_rotation call.
    """
    candidate = pki / 'rotation-candidate'
    markers = ('overlap.json', 'rollback.json', 'switch.json', 'switch-rollback.json')
    stage.require(not any((candidate / name).exists() or (candidate / name).is_symlink()
                          for name in markers), 'finish rotation transition before discard')
    old, _ = prepare_rotation(pki, bridge, routing, network, for_abort=True,
                              validate_only=True)
    authority = pki / 'installation'
    file_bytes(authority / 'ca.key', 0o600)
    verify_pair(authority / 'ca.pem', authority / 'ca.key', authority / 'ca.pem')
    verify_pair(bridge / 'tls/cert.pem', bridge / 'tls/key.pem', authority / 'ca.pem',
                network['control'])
    stage.require(all(file_bytes(path / 'ca.pem', 0o444) == old
                      for path in (bridge, routing)), 'old trust must be active')
    required = {'binding.json', 'ca.pem'}
    optional = {'ca.key': 0o600, 'cert.pem': 0o444, 'key.pem': 0o600}
    children = {child.name for child in candidate.iterdir()}
    stage.require(required <= children, 'incomplete candidate cannot be discarded')
    for name, mode in (('binding.json', 0o600), ('ca.pem', 0o444)):
        file_bytes(candidate / name, mode)
    for name, mode in optional.items():
        if name in children:
            file_bytes(candidate / name, mode)
    for name in children - required - optional.keys():
        match = re.fullmatch(r'used-(?:controller|ha)-([0-9a-f]{64})\.json', name)
        stage.require(match is not None and file_bytes(candidate / name, 0o600) ==
                      json_bytes({'nonce': match.group(1)}), 'unexpected candidate contents')

    prepared = bridge / '.rotation-leaf'
    if prepared.exists() or prepared.is_symlink():
        info = prepared.lstat()
        stage.require(stat.S_ISDIR(info.st_mode) and (info.st_uid, info.st_gid) ==
                      (ROOT_UID, ROOT_UID) and stat.S_IMODE(info.st_mode) == 0o700 and
                      {child.name for child in prepared.iterdir()} == {'generation'},
                      'unsafe rotation staging')
        generation = prepared / 'generation'
        info = generation.lstat()
        stage.require(stat.S_ISDIR(info.st_mode) and (info.st_uid, info.st_gid) ==
                      (ROOT_UID, ROOT_UID) and stat.S_IMODE(info.st_mode) == 0o755 and
                      {child.name for child in generation.iterdir()} == {'cert.pem', 'key.pem'},
                      'unsafe staged generation')
        staged_cert = file_bytes(generation / 'cert.pem', 0o444)
        if 'cert.pem' in children:
            stage.require(staged_cert == file_bytes(candidate / 'cert.pem', 0o444), 'staged leaf differs')
        file_bytes(generation / 'key.pem', 0o600, stage.BRIDGE_UID)
        verify_pair(generation / 'cert.pem', generation / 'key.pem', candidate / 'ca.pem',
                    network['control'], check_time=False)
    leaf_pending = bridge / '.rotation-leaf-pending'
    remove_pending(leaf_pending)
    if prepared.exists():
        os.rename(prepared, leaf_pending)
        certs.fsync_directory(bridge)
        remove_pending(leaf_pending)
    pending = pki / '.rotation-candidate-pending'
    remove_pending(pending)
    os.rename(candidate, pending)
    certs.fsync_directory(pki)
    remove_pending(pending)


def stage_rotation_leaf(pki, bridge, routing, network, *, validate_only=False):
    """Stage the candidate leaf privately; never exchange the active leaf.

    The caller holds the certificate lock. HA and controller adoption still
    need independent confirmation before any active certificate switch.
    """
    candidate = pki / 'rotation-candidate'
    overlap = candidate / 'overlap.json'
    rollback = candidate / 'rollback.json'
    switching = candidate / 'switch.json'
    switch_rollback = candidate / 'switch-rollback.json'
    stage.require(not any(path.exists() or path.is_symlink()
                          for path in (rollback, switching, switch_rollback)),
                  'another rotation transition is in progress')
    old, new = prepare_rotation(pki, bridge, routing, network, resume_overlap=True,
                                validate_only=validate_only)
    expected = json_bytes({'old_ca_sha256': hashlib.sha256(old).hexdigest(),
                           'new_ca_sha256': hashlib.sha256(new).hexdigest()})
    stage.require(file_bytes(overlap, 0o600) == expected, 'invalid overlap journal')
    stage.require(all(file_bytes(path / 'ca.pem', 0o444) == old + new
                      for path in (bridge, routing)), 'trust overlap incomplete')
    cert = file_bytes(candidate / 'cert.pem', 0o444)
    key = file_bytes(candidate / 'key.pem', 0o600)
    prepared = bridge / '.rotation-leaf'
    pending = bridge / '.rotation-leaf-pending'

    def verify_generation(parent):
        info = parent.lstat()
        stage.require(stat.S_ISDIR(info.st_mode) and
                      (info.st_uid, info.st_gid) == (ROOT_UID, ROOT_UID) and
                      stat.S_IMODE(info.st_mode) == 0o700, 'unsafe rotation staging')
        stage.require({child.name for child in parent.iterdir()} == {'generation'},
                      'unexpected rotation staging contents')
        generation = parent / 'generation'
        info = generation.lstat()
        stage.require(stat.S_ISDIR(info.st_mode) and
                      (info.st_uid, info.st_gid) == (ROOT_UID, ROOT_UID) and
                      stat.S_IMODE(info.st_mode) == 0o755, 'unsafe rotation generation')
        stage.require({child.name for child in generation.iterdir()} == {'cert.pem', 'key.pem'},
                      'unexpected rotation generation contents')
        stage.require(file_bytes(generation / 'cert.pem', 0o444) == cert and
                      file_bytes(generation / 'key.pem', 0o600, stage.BRIDGE_UID) == key,
                      'rotation leaf differs from candidate')
        verify_pair(generation / 'cert.pem', generation / 'key.pem', candidate / 'ca.pem',
                    network['control'])

    if prepared.exists() or prepared.is_symlink():
        verify_generation(prepared)
        if not validate_only:
            remove_pending(pending)
        return
    stage.require(not validate_only, 'rotation leaf has not been staged')
    remove_pending(pending)
    pending.mkdir(mode=0o700)
    generation = pending / 'generation'
    generation.mkdir(mode=0o755)
    generation.chmod(0o755)
    stage.write(generation / 'cert.pem', cert, 0o444)
    stage.write(generation / 'key.pem', key, 0o600)
    os.chown(generation / 'key.pem', stage.BRIDGE_UID, stage.BRIDGE_UID)
    verify_generation(pending)
    sync_files(pending)
    os.rename(pending, prepared)
    certs.fsync_directory(bridge)


def _certificate_sha256(path):
    return hashlib.sha256(stage.openssl('x509', '-in', path, '-outform', 'DER')).hexdigest()


def _rotation_boot_id():
    value = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    stage.require(str(uuid.UUID(value)) == value, 'invalid host boot identity')
    return value


def _rotation_state_directory(state):
    info = state.lstat()
    stage.require(stat.S_ISDIR(info.st_mode) and
                  (info.st_uid, info.st_gid) == (ROOT_UID, ROOT_UID) and
                  stat.S_IMODE(info.st_mode) == 0o700, 'invalid routing state directory')


def _rotation_challenge_expected(pki, bridge, routing, state, network, boot, *, validate_only=False,
                                 after_switch=False):
    _rotation_state_directory(state)
    identity = stage.strict_json(file_bytes(pki / 'installation/identity.json', 0o600))
    owner = file_bytes(state / 'owner-id', 0o600, limit=32).decode('ascii')
    stage.require(re.fullmatch(r'[0-9a-f]{32}', owner) is not None, 'invalid routing ownership')
    stage.require(type(boot) is str and str(uuid.UUID(boot)) == boot, 'invalid host boot identity')
    if after_switch:
        _, _, active, _, old_leaf, _ = _rotation_leaf_switch_state(pki, bridge, routing, network)
        stage.require(old_leaf != active, 'replacement leaf is not active')
    else:
        stage_rotation_leaf(pki, bridge, routing, network, validate_only=validate_only)
    old_ca = _certificate_sha256(pki / 'installation/ca.pem')
    new_ca = _certificate_sha256(pki / 'rotation-candidate/ca.pem')
    expected = {'version': 1, 'display_id': identity['display_id'], 'boot_id': boot,
                'owner_id': owner, 'roots': sorted([old_ca, new_ca]),
                'leaf_sha256': _certificate_sha256(bridge / 'tls/cert.pem'),
                'active_ca_sha256': new_ca if after_switch else old_ca}
    stage.require(old_ca != new_ca, 'rotation roots must differ')
    return expected


def issue_rotation_challenge(pki, bridge, routing, state, network, *, boot_id=None, now=None,
                             after_switch=False):
    """Issue or resume one short-lived local controller challenge under lock.

    This reports no HA adoption and does not switch an active certificate.
    """
    boot = _rotation_boot_id() if boot_id is None else boot_id
    current = time.monotonic_ns() if now is None else now
    stage.require(type(current) is int and 0 <= current <= (2**63 - 1) - CHALLENGE_NS,
                  'invalid monotonic clock')
    stage.require(type(after_switch) is bool, 'invalid rotation phase')
    expected = _rotation_challenge_expected(pki, bridge, routing, state, network, boot,
                                            after_switch=after_switch)
    path = state / ROTATION_CHALLENGE
    pending = state / ('.' + ROTATION_CHALLENGE + '.pending')
    if path.exists() or path.is_symlink():
        previous = stage.strict_json(file_bytes(path, 0o600, limit=4096))
        keys = set(expected) | {'nonce', 'created_monotonic_ns', 'expires_monotonic_ns'}
        stage.require(type(previous) is dict and set(previous) == keys and
                      type(previous['version']) is int and previous['version'] == 1 and
                      type(previous['boot_id']) is str and
                      str(uuid.UUID(previous['boot_id'])) == previous['boot_id'] and
                      type(previous['display_id']) is str and
                      str(uuid.UUID(previous['display_id'], version=4)) == previous['display_id'] and
                      type(previous['owner_id']) is str and re.fullmatch(r'[0-9a-f]{32}', previous['owner_id']) and
                      type(previous['nonce']) is str and re.fullmatch(r'[0-9a-f]{64}', previous['nonce']) and
                      type(previous['roots']) is list and len(previous['roots']) == 2 and
                      all(type(root) is str and re.fullmatch(r'[0-9a-f]{64}', root) for root in previous['roots']) and
                      previous['roots'] == sorted(set(previous['roots'])) and
                      type(previous['leaf_sha256']) is str and re.fullmatch(r'[0-9a-f]{64}', previous['leaf_sha256']) and
                      type(previous['active_ca_sha256']) is str and previous['active_ca_sha256'] in previous['roots'] and
                      type(previous['created_monotonic_ns']) is int and
                      type(previous['expires_monotonic_ns']) is int and
                      0 <= previous['created_monotonic_ns'] < previous['expires_monotonic_ns'] and
                      previous['expires_monotonic_ns'] - previous['created_monotonic_ns'] == CHALLENGE_NS,
                      'conflicting rotation challenge')
        if previous['boot_id'] == boot:
            stage.require(current >= previous['created_monotonic_ns'], 'monotonic clock moved backwards')
            if current <= previous['expires_monotonic_ns']:
                used = [pki / 'rotation-candidate' / (prefix + previous['nonce'] + '.json')
                        for prefix in ('used-controller-', 'used-ha-')]
                consumed = False
                for marker in used:
                    if marker.exists() or marker.is_symlink():
                        stage.require(file_bytes(marker, 0o600) == json_bytes({'nonce': previous['nonce']}),
                                      'invalid used-evidence marker')
                        consumed = True
                if not consumed:
                    stage.require(all(previous[key] == value for key, value in expected.items()),
                                  'active challenge belongs to a different rotation state')
                    receipt_path = state / ROTATION_RECEIPT
                    if not (receipt_path.exists() or receipt_path.is_symlink()):
                        return previous
                    receipt = stage.strict_json(file_bytes(receipt_path, 0o600, limit=4096))
                    stage.require(type(receipt) is dict and type(receipt.get('nonce')) is str and
                                  type(receipt.get('issued_monotonic_ns')) is int,
                                  'invalid controller evidence')
                    if receipt['nonce'] != previous['nonce'] or \
                            0 <= current - receipt['issued_monotonic_ns'] <= RECEIPT_MAX_AGE_NS:
                        return previous
    request = {**expected, 'nonce': secrets.token_hex(32), 'created_monotonic_ns': current,
               'expires_monotonic_ns': current + CHALLENGE_NS}
    if pending.exists() or pending.is_symlink():
        info = pending.lstat()
        stage.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                      (info.st_uid, info.st_gid) == (ROOT_UID, ROOT_UID) and
                      not stat.S_IMODE(info.st_mode) & ~0o600 and info.st_size <= 4096,
                      'unsafe pending rotation challenge')
        pending.unlink()
        certs.fsync_directory(state)
    stage.write(pending, json_bytes(request), 0o600)
    fd = os.open(pending, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(pending, path)
    certs.fsync_directory(state)
    return request


def verify_rotation_controller(pki, bridge, routing, state, network, *, boot_id=None, now=None,
                               after_switch=False):
    """Validate fresh controller evidence; this is not HA adoption proof."""
    boot = _rotation_boot_id() if boot_id is None else boot_id
    current = time.monotonic_ns() if now is None else now
    stage.require(type(current) is int and 0 <= current <= 2**63 - 1, 'invalid monotonic clock')
    stage.require(type(after_switch) is bool, 'invalid rotation phase')
    expected = _rotation_challenge_expected(pki, bridge, routing, state, network, boot,
                                            validate_only=True, after_switch=after_switch)
    request = stage.strict_json(file_bytes(state / ROTATION_CHALLENGE, 0o600, limit=4096))
    request_keys = set(expected) | {'nonce', 'created_monotonic_ns', 'expires_monotonic_ns'}
    stage.require(type(request) is dict and set(request) == request_keys and
                  type(request['version']) is int and
                  all(request[key] == value for key, value in expected.items()) and
                  type(request['nonce']) is str and re.fullmatch(r'[0-9a-f]{64}', request['nonce']) and
                  type(request['created_monotonic_ns']) is int and
                  type(request['expires_monotonic_ns']) is int and
                  0 <= request['created_monotonic_ns'] <= current <= request['expires_monotonic_ns'] and
                  request['expires_monotonic_ns'] - request['created_monotonic_ns'] == CHALLENGE_NS,
                  'controller challenge is invalid or expired')
    receipt = stage.strict_json(file_bytes(state / ROTATION_RECEIPT, 0o600, limit=4096))
    receipt_keys = {'version', 'nonce', 'display_id', 'boot_id', 'owner_id', 'roots',
                    'leaf_sha256', 'active_ca_sha256', 'bridge_epoch', 'issued_monotonic_ns'}
    stage.require(type(receipt) is dict and set(receipt) == receipt_keys and
                  type(receipt['version']) is int and
                  all(receipt[key] == request[key] for key in
                      ('version', 'nonce', 'display_id', 'boot_id', 'owner_id', 'roots',
                       'leaf_sha256', 'active_ca_sha256')) and
                  type(receipt['bridge_epoch']) is str and
                  str(uuid.UUID(receipt['bridge_epoch'], version=4)) == receipt['bridge_epoch'] and
                  type(receipt['issued_monotonic_ns']) is int and
                  request['created_monotonic_ns'] <= receipt['issued_monotonic_ns'] <= current and
                  current - receipt['issued_monotonic_ns'] <= RECEIPT_MAX_AGE_NS,
                  'controller evidence is invalid or stale')
    return {'nonce': request['nonce'], 'bridge_epoch': receipt['bridge_epoch'],
            'issued_monotonic_ns': receipt['issued_monotonic_ns']}


def _decode_ha_proof_bytes(value, size):
    expected_length = (size * 8 + 5) // 6
    stage.require(type(value) is str and len(value) == expected_length and
                  re.fullmatch(r'[A-Za-z0-9_-]+', value), 'invalid HA proof encoding')
    try:
        data = base64.b64decode(value + '=' * (-len(value) % 4), altchars=b'-_', validate=True)
    except ValueError:
        raise ValueError('invalid HA proof encoding') from None
    stage.require(len(data) == size and
                  base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii') == value,
                  'invalid HA proof encoding')
    return data


def initialize_rotation_exchange(path):
    """Create a dedicated bridge-owned mailbox, without exposing CA keys."""
    info = path.lstat()
    stage.require(stat.S_ISDIR(info.st_mode) and not info.st_mode & 0o022,
                  'unsafe rotation mailbox')
    if ((info.st_uid, info.st_gid) == (stage.BRIDGE_UID, stage.BRIDGE_UID) and
            stat.S_IMODE(info.st_mode) == 0o700):
        return
    if (info.st_uid, info.st_gid) == (ROOT_UID, ROOT_UID):
        stage.require(not any(path.iterdir()), 'unexpected uninitialized rotation mailbox contents')
        path.chmod(0o700)
        os.chown(path, stage.BRIDGE_UID, stage.BRIDGE_UID)
        certs.fsync_directory(path)
    else:
        stage.require((info.st_uid, info.st_gid) == (stage.BRIDGE_UID, stage.BRIDGE_UID) and
                      stat.S_IMODE(info.st_mode) == 0o700, 'unsafe rotation mailbox owner')


def read_rotation_message(path, name):
    """Read one bounded message through a stable, no-follow descriptor."""
    stage.require(name in ('registration', 'acknowledgment'), 'invalid rotation mailbox message')
    parent = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(parent)
        stage.require(stat.S_ISDIR(info.st_mode) and
                      (info.st_uid, info.st_gid) == (stage.BRIDGE_UID, stage.BRIDGE_UID) and
                      stat.S_IMODE(info.st_mode) == 0o700, 'unsafe rotation mailbox')
        try:
            fd = os.open(name + '.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        except FileNotFoundError:
            return None
    finally:
        os.close(parent)
    try:
        before = os.fstat(fd)
        stage.require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
                      (before.st_uid, before.st_gid) == (stage.BRIDGE_UID, stage.BRIDGE_UID) and
                      stat.S_IMODE(before.st_mode) == 0o600 and 0 < before.st_size <= 4096,
                      'unsafe rotation mailbox message')
        raw = os.read(fd, 4097)
        after = os.fstat(fd)
        stage.require(len(raw) == before.st_size and
                      (before.st_dev, before.st_ino, before.st_size, before.st_ctime_ns) ==
                      (after.st_dev, after.st_ino, after.st_size, after.st_ctime_ns),
                      'rotation mailbox message changed')
        value = stage.strict_json(raw)
        stage.require(type(value) is dict, 'invalid rotation mailbox message')
        return value
    finally:
        os.close(fd)


def _publish_ha_data(bridge, name, value):
    stage.require(name in ('challenge', 'identity') and type(value) is dict,
                  'invalid published HA rotation data')
    target = bridge / ('rotation-' + name + '.json')
    pending = bridge / ('.rotation-' + name + '.pending')
    raw = json_bytes(value)
    stage.require(0 < len(raw) <= 4096, 'invalid HA rotation data')
    if target.exists() or target.is_symlink():
        if file_bytes(target, 0o444, limit=4096) == raw:
            return
    if pending.exists() or pending.is_symlink():
        info = pending.lstat()
        stage.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                      (info.st_uid, info.st_gid) == (ROOT_UID, ROOT_UID) and
                      not stat.S_IMODE(info.st_mode) & ~0o644, 'unsafe pending HA challenge')
        pending.unlink()
    stage.write(pending, raw, 0o444)
    fd = os.open(pending, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(pending, target)
    certs.fsync_directory(bridge)


def publish_ha_challenge(bridge, challenge):
    """Publish bounded public challenge data through the read-only volume."""
    _publish_ha_data(bridge, 'challenge', challenge)


def clear_ha_challenge(bridge):
    target = bridge / 'rotation-challenge.json'
    if target.exists() or target.is_symlink():
        file_bytes(target, 0o444, limit=4096)
        target.unlink()
        certs.fsync_directory(bridge)


def _verify_ha_signature(public, signature, message):
    with tempfile.TemporaryDirectory(prefix='flightwall-ha-proof-') as temp:
        directory = Path(temp)
        stage.write(directory / 'identity.der', ED25519_PUBLIC_DER_PREFIX + public, 0o600)
        stage.write(directory / 'signature', signature, 0o600)
        stage.write(directory / 'message', message, 0o600)
        try:
            stage.openssl('pkeyutl', '-verify', '-rawin', '-pubin', '-keyform', 'DER',
                          '-inkey', directory / 'identity.der', '-sigfile', directory / 'signature',
                          '-in', directory / 'message')
        except (subprocess.SubprocessError, OSError):
            raise ValueError('HA rotation signature verification failed') from None


def pin_ha_identity(pki, network, registration):
    """Pin a proof-of-possession after an authenticated existing enrollment.

    This function does not authenticate transport: callers must establish that
    registration came over the existing authenticated, CA-verified HA channel.
    It never replaces an identity. Caller holds the certificate lock.
    """
    authority = pki / 'installation'
    identity = stage.strict_json(file_bytes(authority / 'identity.json', 0o600))
    file_bytes(authority / 'ca.pem', 0o444)
    stage.require(identity['network'] == network, 'network settings changed')
    stage.require(type(registration) is dict and set(registration) ==
                  {'version', 'display_id', 'active_ca_sha256', 'public_key', 'signature'} and
                  type(registration['version']) is int and registration['version'] == 1 and
                  registration['display_id'] == identity['display_id'] and
                  registration['active_ca_sha256'] == _certificate_sha256(authority / 'ca.pem'),
                  'HA identity registration does not match installation')
    public = _decode_ha_proof_bytes(registration['public_key'], 32)
    signature = _decode_ha_proof_bytes(registration['signature'], 64)
    record = {key: registration[key] for key in
              ('version', 'display_id', 'active_ca_sha256', 'public_key')}
    message = HA_REGISTRATION_DOMAIN + json.dumps(record, sort_keys=True, separators=(',', ':'),
                                                  ensure_ascii=True).encode('ascii')
    _verify_ha_signature(public, signature, message)
    pin = authority / 'ha-identity.pub'
    candidate = pki / 'rotation-candidate'
    if not (pin.exists() or pin.is_symlink()):
        stage.require(not (candidate.exists() or candidate.is_symlink()),
                      'HA identity must be enrolled before rotation starts')
    atomic_file(pin, (registration['public_key'] + '\n').encode(), 0o600)


def _ha_rotation_challenge(pki, bridge, routing, state, network, *, after_switch=False,
                           boot_id=None, now=None):
    """Bind HA's challenge to independently validated controller evidence."""
    controller = verify_rotation_controller(pki, bridge, routing, state, network,
                                            after_switch=after_switch, boot_id=boot_id, now=now)
    request_bytes = file_bytes(state / ROTATION_CHALLENGE, 0o600, limit=4096)
    request = stage.strict_json(request_bytes)
    stage.require(type(request) is dict and request.get('nonce') == controller['nonce'],
                  'controller challenge changed')
    used = [pki / 'rotation-candidate' / (prefix + controller['nonce'] + '.json')
            for prefix in ('used-ha-', 'used-controller-')]
    stage.require(not any(path.exists() or path.is_symlink() for path in used),
                  'rotation evidence already consumed')
    challenge = {
        **request, 'purpose': 'ha_ca_rotation', 'phase': 'after' if after_switch else 'before',
        'bridge_epoch': controller['bridge_epoch'],
    }
    stage.require(not any(path.exists() or path.is_symlink() for path in used) and
                  file_bytes(state / ROTATION_CHALLENGE, 0o600, limit=4096) == request_bytes and
                  verify_rotation_controller(pki, bridge, routing, state, network,
                      after_switch=after_switch, boot_id=boot_id, now=now) == controller,
                  'controller evidence changed during HA challenge creation')
    return challenge, controller, request_bytes


def ha_rotation_challenge(pki, bridge, routing, state, network, *, after_switch=False,
                          boot_id=None, now=None):
    """Return a fresh, validated HA challenge; this does not switch trust."""
    challenge, _, _ = _ha_rotation_challenge(
        pki, bridge, routing, state, network, after_switch=after_switch, boot_id=boot_id, now=now
    )
    return challenge


def verify_ha_rotation_evidence(pki, bridge, routing, state, network, evidence, *,
                                after_switch=False, boot_id=None, now=None):
    """Verify signed HA evidence against a pre-pinned identity and fresh controller proof.

    This internal verifier does not pin a key, consume evidence, or switch a
    certificate. Its caller must hold the certificate lock. Public-key
    provisioning and the replay-safe transition gate are separate work.
    """
    challenge, controller, request_bytes = _ha_rotation_challenge(
        pki, bridge, routing, state, network, after_switch=after_switch, boot_id=boot_id, now=now
    )
    stage.require(type(evidence) is dict and set(evidence) == {'challenge', 'public_key', 'signature'} and
                  type(evidence['challenge']) is dict and evidence['challenge'] == challenge and
                  type(evidence['challenge'].get('version')) is int and
                  type(evidence['challenge'].get('created_monotonic_ns')) is int and
                  type(evidence['challenge'].get('expires_monotonic_ns')) is int,
                  'HA proof does not match current rotation')
    pin_path = pki / 'installation/ha-identity.pub'
    pin_bytes = file_bytes(pin_path, 0o600, limit=128)
    pinned = pin_bytes.decode('ascii').strip()
    public = _decode_ha_proof_bytes(evidence['public_key'], 32)
    stage.require(evidence['public_key'] == pinned, 'HA identity does not match pinned enrollment')
    signature = _decode_ha_proof_bytes(evidence['signature'], 64)
    used = [pki / 'rotation-candidate' / (prefix + controller['nonce'] + '.json')
            for prefix in ('used-ha-', 'used-controller-')]
    stage.require(not any(path.exists() or path.is_symlink() for path in used),
                  'rotation evidence already consumed')
    message = HA_EVIDENCE_DOMAIN + json.dumps(challenge, sort_keys=True, separators=(',', ':'),
                                             ensure_ascii=True).encode('ascii')
    _verify_ha_signature(public, signature, message)
    stage.require(not any(path.exists() or path.is_symlink() for path in used) and
                  file_bytes(pin_path, 0o600, limit=128) == pin_bytes and
                  file_bytes(state / ROTATION_CHALLENGE, 0o600, limit=4096) == request_bytes and
                  verify_rotation_controller(pki, bridge, routing, state, network,
                      after_switch=after_switch, boot_id=boot_id, now=now) == controller,
                  'controller evidence changed during HA verification')
    return {'nonce': controller['nonce'], 'bridge_epoch': controller['bridge_epoch'],
            'issued_monotonic_ns': controller['issued_monotonic_ns']}


def consume_ha_rotation_evidence(pki, bridge, routing, state, network, evidence, *,
                                 after_switch=False, boot_id=None, now=None):
    """Consume both proofs durably; an interruption requires a fresh challenge."""
    verified = verify_ha_rotation_evidence(pki, bridge, routing, state, network,
                                           evidence, after_switch=after_switch, boot_id=boot_id, now=now)
    candidate = pki / 'rotation-candidate'
    request_path = state / ROTATION_CHALLENGE
    request_bytes = file_bytes(request_path, 0o600, limit=4096)
    pin_path = pki / 'installation/ha-identity.pub'
    pin_bytes = file_bytes(pin_path, 0o600, limit=128)
    signed_request = {key: value for key, value in evidence['challenge'].items()
                      if key not in ('purpose', 'phase', 'bridge_epoch')}
    stage.require(stage.strict_json(request_bytes) == signed_request and
                  pin_bytes.decode('ascii').strip() == evidence['public_key'],
                  'rotation evidence changed before consumption')
    for prefix in ('used-ha-', 'used-controller-'):
        marker = candidate / (prefix + verified['nonce'] + '.json')
        stage.require(not (marker.exists() or marker.is_symlink()), 'rotation evidence already consumed')
        atomic_file(marker, json_bytes({'nonce': verified['nonce']}), 0o600)
    stage.require(file_bytes(request_path, 0o600, limit=4096) == request_bytes and
                  file_bytes(pin_path, 0o600, limit=128) == pin_bytes and
                  verify_rotation_controller(pki, bridge, routing, state, network,
                      after_switch=after_switch, boot_id=boot_id, now=now) == verified,
                  'rotation evidence changed before switch')
    return verified


def acknowledged_rotation_switch(pki, bridge, routing, state, network, evidence, *,
                                 boot_id=None, now=None):
    """Consume a fresh HA acknowledgment before journaling a leaf switch."""
    consume_ha_rotation_evidence(pki, bridge, routing, state, network, evidence,
                                boot_id=boot_id, now=now)
    return switch_rotation_leaf(pki, bridge, routing, network)


def prepare_rotation_retirement(pki, bridge, routing, network):
    """Stage the next authority without modifying the active one."""
    old, new, active, _, old_leaf, _ = _rotation_leaf_switch_state(pki, bridge, routing, network)
    stage.require(active != old_leaf, 'replacement leaf is not active')
    authority, candidate = pki / 'installation', pki / 'rotation-candidate'
    next_authority = pki / 'retirement-next'
    if not (next_authority.exists() or next_authority.is_symlink()):
        next_authority.mkdir(mode=0o700)
        certs.fsync_directory(pki)
    info = next_authority.lstat()
    stage.require(stat.S_ISDIR(info.st_mode) and (info.st_uid, info.st_gid) == (ROOT_UID, ROOT_UID) and
                  stat.S_IMODE(info.st_mode) == 0o700, 'unsafe retirement authority')
    for name, source, mode in (('identity.json', authority / 'identity.json', 0o600),
                               ('ha-identity.pub', authority / 'ha-identity.pub', 0o600),
                               ('ca.pem', candidate / 'ca.pem', 0o444),
                               ('ca.key', candidate / 'ca.key', 0o600)):
        atomic_file(next_authority / name, file_bytes(source, mode), mode)
    verify_pair(next_authority / 'ca.pem', next_authority / 'ca.key', next_authority / 'ca.pem')
    verify_pair(active / 'cert.pem', active / 'key.pem', next_authority / 'ca.pem', network['control'])
    return {'version': 1, 'old_ca': hashlib.sha256(old).hexdigest(),
            'new_ca': hashlib.sha256(new).hexdigest()}


def resume_rotation_retirement(pki, bridge, routing, network):
    """Complete a journaled CA promotion and remove old trust and keys."""
    journal, authority, previous = (pki / 'retirement.json', pki / 'installation',
                                    pki / 'retirement-next')
    cleanup = pki / 'retirement-cleanup'
    record = stage.strict_json(file_bytes(journal, 0o600, limit=1024))
    stage.require(type(record) is dict and set(record) == {'version', 'old_ca', 'new_ca'} and
                  type(record['version']) is int and record['version'] == 1 and
                  all(type(record[k]) is str and re.fullmatch(r'[0-9a-f]{64}', record[k])
                      for k in ('old_ca', 'new_ca')) and record['old_ca'] != record['new_ca'],
                  'invalid retirement journal')
    active_ca = file_bytes(authority / 'ca.pem', 0o444)
    active_hash = hashlib.sha256(active_ca).hexdigest()
    stage.require(active_hash in (record['old_ca'], record['new_ca']), 'unexpected active authority')
    if active_hash == record['old_ca']:
        new = file_bytes(previous / 'ca.pem', 0o444)
        stage.require(hashlib.sha256(new).hexdigest() == record['new_ca'] and
                      file_bytes(previous / 'identity.json', 0o600) == file_bytes(authority / 'identity.json', 0o600) and
                      file_bytes(previous / 'ha-identity.pub', 0o600) == file_bytes(authority / 'ha-identity.pub', 0o600),
                      'retirement authority differs')
        verify_pair(previous / 'ca.pem', previous / 'ca.key', previous / 'ca.pem')
        verify_pair(bridge / 'tls/cert.pem', bridge / 'tls/key.pem', previous / 'ca.pem', network['control'])
        certs.exchange(authority, previous)
        certs.fsync_directory(pki)
        active_ca = new
    stage.require(hashlib.sha256(active_ca).hexdigest() == record['new_ca'], 'new authority not active')
    verify_pair(authority / 'ca.pem', authority / 'ca.key', authority / 'ca.pem')
    verify_pair(bridge / 'tls/cert.pem', bridge / 'tls/key.pem', authority / 'ca.pem', network['control'])
    file_bytes(authority / 'identity.json', 0o600)
    file_bytes(authority / 'ha-identity.pub', 0o600)
    if previous.exists() or previous.is_symlink():
        stage.require(not (cleanup.exists() or cleanup.is_symlink()),
                      'conflicting retirement cleanup')
        old = file_bytes(previous / 'ca.pem', 0o444)
        stage.require(hashlib.sha256(old).hexdigest() == record['old_ca'] and
                      file_bytes(previous / 'identity.json', 0o600) == file_bytes(authority / 'identity.json', 0o600) and
                      file_bytes(previous / 'ha-identity.pub', 0o600) == file_bytes(authority / 'ha-identity.pub', 0o600),
                      'previous authority differs')
        for path in (bridge, routing):
            _replace_overlap(path / 'ca.pem', old + active_ca, active_ca)
        # Once both copies are verified, move the validated old authority to
        # a cleanup-only path. Its contents may then be partially removed on
        # crash without making the journal depend on files that no longer exist.
        stage.require(all(file_bytes(path / 'ca.pem', 0o444) == active_ca for path in (bridge, routing)),
                      'retirement trust copies incomplete')
        os.rename(previous, cleanup)
        certs.fsync_directory(pki)
    else:
        stage.require(all(file_bytes(path / 'ca.pem', 0o444) == active_ca for path in (bridge, routing)),
                      'retirement trust copies incomplete')
    for path in (pki / 'rotation-candidate', bridge / '.rotation-leaf', cleanup):
        remove_pending(path)
    journal.unlink()
    certs.fsync_directory(pki)
    return active_ca


def acknowledged_rotation_retirement(pki, bridge, routing, state, network, evidence, *,
                                     boot_id=None, now=None):
    """Require new-leaf adoption before journaling authority promotion."""
    record = prepare_rotation_retirement(pki, bridge, routing, network)
    consume_ha_rotation_evidence(pki, bridge, routing, state, network, evidence,
                                after_switch=True, boot_id=boot_id, now=now)
    atomic_file(pki / 'retirement.json', json_bytes(record), 0o600)
    return resume_rotation_retirement(pki, bridge, routing, network)


def rotation_tick(pki, bridge, routing, state, exchange, network, *, boot_id=None, now=None):
    """Advance the pre-switch handoff once; caller holds the certificate lock.

    An unavailable HA or controller is expected and preserves current trust.
    This primitive is not yet scheduled by the certificate service.
    """
    journal = pki / 'retirement.json'
    if journal.exists() or journal.is_symlink():
        resume_rotation_retirement(pki, bridge, routing, network)
        clear_ha_challenge(bridge)
        return 'retired'
    candidate = pki / 'rotation-candidate'
    switch_rollback = candidate / 'switch-rollback.json'
    rollback = candidate / 'rollback.json'
    switching = candidate / 'switch.json'
    if switch_rollback.exists() or switch_rollback.is_symlink():
        abort_rotation_leaf_switch(pki, bridge, routing, network)
        discard_aborted_rotation(pki, bridge, routing, network)
        clear_ha_challenge(bridge)
        return 'rollback_completed'
    if rollback.exists() or rollback.is_symlink():
        abort_rotation_overlap(pki, bridge, routing, network)
        discard_aborted_rotation(pki, bridge, routing, network)
        clear_ha_challenge(bridge)
        return 'rollback_completed'
    if switching.exists() or switching.is_symlink():
        try:
            _, _, active, _, old_leaf, _ = _rotation_leaf_switch_state(pki, bridge, routing, network)
            if active == old_leaf:
                resume_rotation_leaf_switch(pki, bridge, routing, network)
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
            abort_rotation_leaf_switch(pki, bridge, routing, network)
            discard_aborted_rotation(pki, bridge, routing, network)
            clear_ha_challenge(bridge)
            return 'rollback_completed'
    pin = pki / 'installation/ha-identity.pub'
    if not (pin.exists() or pin.is_symlink()):
        registration = read_rotation_message(exchange, 'registration')
        if registration is None:
            return 'awaiting_registration'
        pin_ha_identity(pki, network, registration)
    public_key = file_bytes(pin, 0o600, limit=128).decode('ascii').strip()
    _decode_ha_proof_bytes(public_key, 32)
    _publish_ha_data(bridge, 'identity', {'public_key': public_key})
    if not (candidate.exists() or candidate.is_symlink()):
        if certs.valid_for(pki / 'installation/ca.pem', 400 * certs.DAY):
            clear_ha_challenge(bridge)
            return 'idle'
        prepare_rotation(pki, bridge, routing, network)
    after_switch = switching.exists() or switching.is_symlink()
    if not after_switch:
        try:
            install_rotation_overlap(pki, bridge, routing, network)
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
            overlap = candidate / 'overlap.json'
            if overlap.exists() or overlap.is_symlink():
                abort_rotation_overlap(pki, bridge, routing, network)
            discard_aborted_rotation(pki, bridge, routing, network)
            clear_ha_challenge(bridge)
            return 'candidate_discarded'
    issue_rotation_challenge(pki, bridge, routing, state, network, boot_id=boot_id, now=now,
                             after_switch=after_switch)
    try:
        challenge = ha_rotation_challenge(pki, bridge, routing, state, network,
                                          boot_id=boot_id, now=now, after_switch=after_switch)
    except (FileNotFoundError, ValueError):
        return 'awaiting_controller'
    publish_ha_challenge(bridge, challenge)
    evidence = read_rotation_message(exchange, 'acknowledgment')
    if evidence is None or evidence.get('challenge') != challenge:
        return 'awaiting_home_assistant'
    if after_switch:
        acknowledged_rotation_retirement(pki, bridge, routing, state, network, evidence,
                                         boot_id=boot_id, now=now)
        clear_ha_challenge(bridge)
        return 'retired'
    acknowledged_rotation_switch(pki, bridge, routing, state, network, evidence,
                                  boot_id=boot_id, now=now)
    return 'switched'


def switch_rotation_leaf(pki, bridge, routing, network):
    """Internal switch primitive; caller must hold lock and verify adoption.

    Normal operation calls this only through the signed HA and controller gate.
    Its journal makes an interrupted directory exchange resumable.
    """
    candidate = pki / 'rotation-candidate'
    marker = candidate / 'switch.json'
    rollback = candidate / 'switch-rollback.json'
    stage.require(not (rollback.exists() or rollback.is_symlink()), 'leaf rollback in progress')
    prepared = bridge / '.rotation-leaf'
    active = bridge / 'tls'
    staged = prepared / 'generation'
    if not (marker.exists() or marker.is_symlink()):
        stage_rotation_leaf(pki, bridge, routing, network)
        old_ca, new_ca = prepare_rotation(pki, bridge, routing, network, resume_overlap=True)
        old_leaf = file_bytes(active / 'cert.pem', 0o444)
        new_leaf = file_bytes(staged / 'cert.pem', 0o444)
        record = {
            'old_ca_sha256': hashlib.sha256(old_ca).hexdigest(),
            'new_ca_sha256': hashlib.sha256(new_ca).hexdigest(),
            'old_leaf_sha256': hashlib.sha256(old_leaf).hexdigest(),
            'new_leaf_sha256': hashlib.sha256(new_leaf).hexdigest(),
        }
        stage.require(record['old_leaf_sha256'] != record['new_leaf_sha256'],
                      'rotation leaf matches active leaf')
        # This durable intent must follow adoption checks in the future public
        # workflow; recovery will complete the exchange once it exists.
        atomic_file(marker, json_bytes(record), 0o600)
    return resume_rotation_leaf_switch(pki, bridge, routing, network)


def _rotation_leaf_switch_state(pki, bridge, routing, network, *, rolling_back=False,
                                for_abort=False):
    """Validate both leaf generations and their journal without changing them."""
    candidate = pki / 'rotation-candidate'
    switching = candidate / 'switch.json'
    rollback = candidate / 'switch-rollback.json'
    marker = rollback if rolling_back else switching
    record = stage.strict_json(file_bytes(marker, 0o600))
    keys = {'old_ca_sha256', 'new_ca_sha256', 'old_leaf_sha256', 'new_leaf_sha256'}
    stage.require(type(record) is dict and set(record) == keys and
                  all(type(value) is str and len(value) == 64 and
                      all(char in '0123456789abcdef' for char in value)
                      for value in record.values()), 'invalid switch journal')
    old_ca, new_ca = prepare_rotation(pki, bridge, routing, network,
                                     resume_overlap=True, for_abort=True, resume_switch=True)
    stage.require(record['old_ca_sha256'] == hashlib.sha256(old_ca).hexdigest() and
                  record['new_ca_sha256'] == hashlib.sha256(new_ca).hexdigest() and
                  record['old_leaf_sha256'] != record['new_leaf_sha256'],
                  'switch journal does not match installation')
    overlap = candidate / 'overlap.json'
    expected_overlap = json_bytes({'old_ca_sha256': record['old_ca_sha256'],
                                   'new_ca_sha256': record['new_ca_sha256']})
    if rolling_back and not (switching.exists() or switching.is_symlink()):
        # The old leaf must already be active when trust rollback has begun.
        if overlap.exists() or overlap.is_symlink():
            stage.require(file_bytes(overlap, 0o600) == expected_overlap,
                          'invalid overlap journal')
    else:
        stage.require(file_bytes(overlap, 0o600) == expected_overlap and
                      all(file_bytes(path / 'ca.pem', 0o444) == old_ca + new_ca
                          for path in (bridge, routing)) and
                      not ((candidate / 'rollback.json').exists() or
                           (candidate / 'rollback.json').is_symlink()),
                      'complete trust overlap required')
    if rolling_back and (switching.exists() or switching.is_symlink()):
        stage.require(file_bytes(switching, 0o600) == file_bytes(rollback, 0o600),
                      'conflicting leaf journals')
    prepared = bridge / '.rotation-leaf'
    info = prepared.lstat()
    stage.require(stat.S_ISDIR(info.st_mode) and
                  (info.st_uid, info.st_gid) == (ROOT_UID, ROOT_UID) and
                  stat.S_IMODE(info.st_mode) == 0o700 and
                  {child.name for child in prepared.iterdir()} == {'generation'},
                  'unsafe rotation staging')
    active, staged = bridge / 'tls', prepared / 'generation'
    for directory in (active, staged):
        info = directory.lstat()
        stage.require(stat.S_ISDIR(info.st_mode) and
                      (info.st_uid, info.st_gid) == (ROOT_UID, ROOT_UID) and
                      stat.S_IMODE(info.st_mode) == 0o755 and
                      {child.name for child in directory.iterdir()} == {'cert.pem', 'key.pem'},
                      'unsafe leaf generation')
        file_bytes(directory / 'key.pem', 0o600, stage.BRIDGE_UID)
    active_hash = hashlib.sha256(file_bytes(active / 'cert.pem', 0o444)).hexdigest()
    staged_hash = hashlib.sha256(file_bytes(staged / 'cert.pem', 0o444)).hexdigest()
    stage.require({active_hash, staged_hash} ==
                  {record['old_leaf_sha256'], record['new_leaf_sha256']},
                  'leaf generations do not match switch journal')
    old_leaf = active if active_hash == record['old_leaf_sha256'] else staged
    new_leaf = staged if old_leaf == active else active
    verify_pair(old_leaf / 'cert.pem', old_leaf / 'key.pem',
                pki / 'installation/ca.pem', network['control'],
                check_time=rolling_back or for_abort)
    verify_pair(new_leaf / 'cert.pem', new_leaf / 'key.pem', candidate / 'ca.pem',
                network['control'], check_time=not (rolling_back or for_abort))
    if rolling_back and not (switching.exists() or switching.is_symlink()):
        stage.require(old_leaf == active, 'old leaf must be active before trust rollback')
    return old_ca, new_ca, active, staged, old_leaf, prepared


def resume_rotation_leaf_switch(pki, bridge, routing, network):
    """Finish only a journaled and fully validated atomic leaf exchange."""
    candidate = pki / 'rotation-candidate'
    rollback = candidate / 'switch-rollback.json'
    stage.require(not (rollback.exists() or rollback.is_symlink()), 'leaf rollback in progress')
    old_ca, new_ca, active, staged, old_leaf, prepared = _rotation_leaf_switch_state(
        pki, bridge, routing, network)
    if old_leaf == active:
        # Do not start a switch if either signing key has disappeared or no
        # longer matches. After an exchange, keep the verified leaf serving
        # and report missing signing material rather than disrupting it.
        file_bytes(pki / 'installation/ca.key', 0o600)
        file_bytes(candidate / 'ca.key', 0o600)
        verify_pair(pki / 'installation/ca.pem', pki / 'installation/ca.key',
                    pki / 'installation/ca.pem')
        verify_pair(candidate / 'ca.pem', candidate / 'ca.key', candidate / 'ca.pem')
        certs.exchange(active, staged)
        certs.fsync_directory(bridge)
        certs.fsync_directory(prepared)
    return old_ca + new_ca


def abort_rotation_leaf_switch(pki, bridge, routing, network):
    """Restore the verified old leaf and old-only trust, with durable recovery."""
    journal = pki / 'retirement.json'
    stage.require(not (journal.exists() or journal.is_symlink()),
                  'finish journaled retirement before aborting')
    candidate = pki / 'rotation-candidate'
    switching = candidate / 'switch.json'
    rollback = candidate / 'switch-rollback.json'
    if not (rollback.exists() or rollback.is_symlink()):
        old_ca, new_ca, active, staged, old_leaf, prepared = _rotation_leaf_switch_state(
            pki, bridge, routing, network, for_abort=True)
        # Never intentionally return to an expired or otherwise invalid leaf.
        verify_pair(old_leaf / 'cert.pem', old_leaf / 'key.pem',
                    pki / 'installation/ca.pem', network['control'])
        atomic_file(rollback, file_bytes(switching, 0o600), 0o600)
    old_ca, new_ca, active, staged, old_leaf, prepared = _rotation_leaf_switch_state(
        pki, bridge, routing, network, rolling_back=True)
    if old_leaf != active:
        certs.exchange(active, staged)
        certs.fsync_directory(bridge)
        certs.fsync_directory(prepared)
    if switching.exists() or switching.is_symlink():
        stage.require(file_bytes(switching, 0o600) == file_bytes(rollback, 0o600),
                      'conflicting leaf journals')
        switching.unlink()
        certs.fsync_directory(candidate)
    overlap = candidate / 'overlap.json'
    trust_rollback = candidate / 'rollback.json'
    if (overlap.exists() or overlap.is_symlink() or
            trust_rollback.exists() or trust_rollback.is_symlink()):
        abort_rotation_overlap(pki, bridge, routing, network)
    else:
        stage.require(all(file_bytes(path / 'ca.pem', 0o444) == old_ca
                          for path in (bridge, routing)), 'old trust not restored')
    file_bytes(rollback, 0o600)
    remove_pending(pki / 'retirement-next')
    rollback.unlink()
    certs.fsync_directory(candidate)
    return old_ca


def reconcile(pki, bridge, routing, state, network, label, *, source=None, force=False):
    for path, mode in ((pki, 0o700), (bridge, 0o755), (routing, 0o700), (state, 0o700)):
        directory(path, mode)
    with locked(pki):
        retirement = pki / 'retirement.json'
        if retirement.exists() or retirement.is_symlink():
            resume_rotation_retirement(pki, bridge, routing, network)
        authority = create_authority(pki, bridge, routing, state, network, label, source)
        identity = stage.strict_json(file_bytes(authority / 'identity.json', 0o600))
        stage.require(identity['network'] == network,
                      'network settings changed; explicit migration required')
        display_id, label, token = stage.enrollment(
            identity['display_id'], identity['label'], identity['token'])
        ca = file_bytes(authority / 'ca.pem', 0o444)
        marker = pki / 'rotation-candidate' / 'overlap.json'
        rollback = pki / 'rotation-candidate' / 'rollback.json'
        switching = pki / 'rotation-candidate' / 'switch.json'
        switch_rollback = pki / 'rotation-candidate' / 'switch-rollback.json'
        switch_pending = switching.exists() or switching.is_symlink()
        if switch_rollback.exists() or switch_rollback.is_symlink():
            stage.require(not force, 'finish rotation rollback before forcing renewal')
            ca = abort_rotation_leaf_switch(pki, bridge, routing, network)
            switch_pending = False
        elif switch_pending:
            stage.require(not force, 'finish rotation before forcing renewal')
            try:
                ca = resume_rotation_leaf_switch(pki, bridge, routing, network)
            except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
                # Complete a rollback only when both journaled leaves and the
                # original current-time-valid leaf can be independently proved.
                ca = abort_rotation_leaf_switch(pki, bridge, routing, network)
                switch_pending = False
                print('Certificate switch incomplete; previous leaf and trust restored.',
                      file=sys.stderr, flush=True)
        elif rollback.exists() or rollback.is_symlink():
            ca = abort_rotation_overlap(pki, bridge, routing, network)
        elif marker.exists() or marker.is_symlink():
            try:
                prepare_rotation(pki, bridge, routing, network, resume_overlap=True)
            except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
                # A missing, expired or invalid candidate must not strand an
                # otherwise valid old installation. Abort only if the old
                # identity, journal and both public trust copies validate.
                ca = abort_rotation_overlap(pki, bridge, routing, network)
                print('Rotation candidate unavailable; trust overlap cancelled.',
                      file=sys.stderr, flush=True)
            else:
                ca = install_rotation_overlap(pki, bridge, routing, network)
        if switch_pending:
            try:
                file_bytes(authority / 'ca.key', 0o600)
                verify_pair(authority / 'ca.pem', authority / 'ca.key', authority / 'ca.pem',
                            check_time=False)
            except (OSError, ValueError, subprocess.SubprocessError):
                # The independently verified active leaf can continue serving;
                # rotation cannot be finalized without resolving key loss.
                print('Rotation incomplete; original CA signing material unavailable.',
                      file=sys.stderr, flush=True)
            try:
                candidate = pki / 'rotation-candidate'
                file_bytes(candidate / 'ca.key', 0o600)
                verify_pair(candidate / 'ca.pem', candidate / 'ca.key', candidate / 'ca.pem',
                            check_time=False)
            except (OSError, ValueError, subprocess.SubprocessError):
                print('Rotation incomplete; replacement CA signing material unavailable.',
                      file=sys.stderr, flush=True)
        else:
            file_bytes(authority / 'ca.key', 0o600)
            verify_pair(authority / 'ca.pem', authority / 'ca.key', authority / 'ca.pem')
        b = dict(display_id=display_id, label=label, device_source=network['device'],
                 device_bind=network['listener'], control_bind=network['control'],
                 device_port=network['device_port'], control_port=network['control_port'],
                 token_file='/config/token', tls_cert='/config/tls/cert.pem',
                 tls_key='/config/tls/key.pem', tls_ca='/config/ca.pem')
        r = dict(**network, display_id=display_id, api_hostname=stage.API_HOST,
                 ca_file='/config/ca.pem', token_file='/config/token')
        for path, cfg, mode, owner in ((bridge, b, 0o444, stage.BRIDGE_UID),
                                       (routing, r, 0o600, ROOT_UID)):
            for filename, expected, perms, uid in (
                ('ca.pem', ca, 0o444, ROOT_UID),
                ('token', (token + '\n').encode(), 0o600, owner),
                (path.name + '.json', json_bytes(cfg), mode, ROOT_UID),
            ):
                target = path / filename
                if target.exists() or target.is_symlink():
                    stage.require(file_bytes(target, perms, uid) == expected,
                                  'persistent configuration differs; refusing to replace it')
        # Validate/generate TLS before publishing the bridge configuration.
        if not switch_pending:
            leaf(bridge, authority, network, force=force)
        for path, cfg, mode, owner in ((bridge, b, 0o444, stage.BRIDGE_UID),
                                       (routing, r, 0o600, ROOT_UID)):
            atomic_file(path / 'ca.pem', ca, 0o444)
            atomic_file(path / 'token', (token + '\n').encode(), 0o600, owner)
            atomic_file(path / (path.name + '.json'), json_bytes(cfg), mode)
        if not certs.valid_for(authority / 'ca.pem', 400 * certs.DAY):
            if os.environ.get('FLIGHTWALL_ROTATION_EXCHANGE') == '1':
                print('Local CA nearing expiry; background rotation will retry until clients are ready.', flush=True)
            else:
                print('Local CA rotation will be required; see certificate maintenance guide.', flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--health', action='store_true')
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--force-renew', action='store_true')
    parser.add_argument('--import-staged', type=Path)
    args = parser.parse_args(argv)
    if args.health:
        return 0 if READY.is_file() else 1
    if (args.force_renew or args.import_staged) and not args.once:
        parser.error('maintenance requires --once')
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    os.umask(0o077)
    exchange_enabled = os.environ.get('FLIGHTWALL_ROTATION_EXCHANGE') == '1'
    exchange = Path('/exchange')
    if not args.once:
        READY.unlink(missing_ok=True)
    while not stop.is_set():
        try:
            stage.require(os.geteuid() == 0, 'certificate manager requires root')
            if exchange_enabled:
                initialize_rotation_exchange(exchange)
            reconcile(*(Path('/' + name) for name in ('pki', 'bridge', 'routing', 'state')),
                      configuration(os.environ), os.environ.get('FLIGHTWALL_LABEL', 'FlightWall'),
                      source=args.import_staged, force=args.force_renew)
        except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
            if not args.once:
                READY.unlink(missing_ok=True)
            print('Certificate maintenance incomplete; check configuration and private volumes.',
                  file=sys.stderr, flush=True)
            return 1
        if args.once:
            return 0
        READY.touch(mode=0o600)
        if not exchange_enabled:
            if stop.wait(CHECK_INTERVAL):
                break
            continue
        next_reconcile = time.monotonic() + CHECK_INTERVAL
        delay = 0
        previous_state = None
        while not stop.wait(delay) and time.monotonic() < next_reconcile:
            try:
                with locked(Path('/pki')):
                    state = rotation_tick(*(Path('/' + name) for name in
                                            ('pki', 'bridge', 'routing', 'state')),
                                          exchange, configuration(os.environ))
                if state != previous_state:
                    print('Certificate rotation: ' + state.replace('_', ' '), flush=True)
                    previous_state = state
                delay = 300 if state == 'idle' else 5 if state == 'awaiting_registration' else 2
            except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
                if previous_state != 'deferred':
                    print('Certificate rotation deferred; existing trust retained.', file=sys.stderr, flush=True)
                    previous_state = 'deferred'
                delay = 10
            delay = min(delay, max(0, next_reconcile - time.monotonic()))
    return 0


if __name__ == '__main__':
    sys.exit(main())

