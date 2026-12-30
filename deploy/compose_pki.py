"""Offline private CA and enrollment for the Compose companion.

Only the certificate container writes configuration volumes. No network,
Docker API, host installation, or firewall access. Named volumes are managed
by the trusted Docker administrator; never mount them in unrelated services.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import stat
import subprocess
import sys
import threading
import uuid

import certificates as certs
import stage

READY = Path('/tmp/flightwall-ready')
CHECK_INTERVAL = 3600
ROOT_UID = 0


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


def leaf(bridge, authority, network, *, force=False):
    active = bridge / 'tls'
    pending = bridge / '.tls-pending'
    ca = authority / 'ca.pem'
    # Both paths share a volume; never mount the individual TLS files.
    # If interrupted before or after exchange, the active path is either
    # absent (first boot) or a complete generation. Validate before cleanup.
    if active.exists() or active.is_symlink():
        directory(active, 0o755)
        file_bytes(active / 'cert.pem', 0o444)
        file_bytes(active / 'key.pem', 0o600, stage.BRIDGE_UID)
        verify_pair(active / 'cert.pem', active / 'key.pem', ca,
                    network['control'], check_time=False)
        if not force and certs.valid_for(active / 'cert.pem', 30 * certs.DAY):
            remove_pending(pending)
            return
    remove_pending(pending)
    pending.mkdir(mode=0o700)
    # OpenSSL work files stay in a separate private scratch directory. The
    # complete candidate generation is published with an atomic exchange.
    work = pending / 'work'
    work.mkdir(mode=0o700)
    candidate = pending / 'tls'
    candidate.mkdir()
    candidate.chmod(0o755)
    stage.generate_leaf(authority, candidate, network['control'], work=work)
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


def prepare_rotation(pki, bridge, routing, network, *, resume_overlap=False, for_abort=False):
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
        remove_pending(pending)
        return active, new_ca
    stage.require(not resume_overlap and not for_abort and all(copy == active for copy in copies),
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
    stage.require(not (rollback.exists() or rollback.is_symlink()),
                  'rotation overlap rollback is in progress')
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
    overlap = candidate / 'overlap.json'
    rollback = candidate / 'rollback.json'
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


def stage_rotation_leaf(pki, bridge, routing, network):
    """Stage the candidate leaf privately; never exchange the active leaf.

    The caller holds the certificate lock. HA and controller adoption still
    need independent confirmation before any active certificate switch.
    """
    candidate = pki / 'rotation-candidate'
    overlap = candidate / 'overlap.json'
    rollback = candidate / 'rollback.json'
    stage.require(not (rollback.exists() or rollback.is_symlink()), 'rollback in progress')
    old, new = prepare_rotation(pki, bridge, routing, network, resume_overlap=True)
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
        remove_pending(pending)
        return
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


def reconcile(pki, bridge, routing, state, network, label, *, source=None, force=False):
    for path, mode in ((pki, 0o700), (bridge, 0o755), (routing, 0o700), (state, 0o700)):
        directory(path, mode)
    with locked(pki):
        authority = create_authority(pki, bridge, routing, state, network, label, source)
        identity = stage.strict_json(file_bytes(authority / 'identity.json', 0o600))
        stage.require(identity['network'] == network,
                      'network settings changed; explicit migration required')
        display_id, label, token = stage.enrollment(
            identity['display_id'], identity['label'], identity['token'])
        ca = file_bytes(authority / 'ca.pem', 0o444)
        marker = pki / 'rotation-candidate' / 'overlap.json'
        rollback = pki / 'rotation-candidate' / 'rollback.json'
        if rollback.exists() or rollback.is_symlink():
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
        leaf(bridge, authority, network, force=force)
        for path, cfg, mode, owner in ((bridge, b, 0o444, stage.BRIDGE_UID),
                                       (routing, r, 0o600, ROOT_UID)):
            atomic_file(path / 'ca.pem', ca, 0o444)
            atomic_file(path / 'token', (token + '\n').encode(), 0o600, owner)
            atomic_file(path / (path.name + '.json'), json_bytes(cfg), mode)
        if not certs.valid_for(authority / 'ca.pem', 400 * certs.DAY):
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
    if not args.once:
        READY.unlink(missing_ok=True)
    while not stop.is_set():
        try:
            stage.require(os.geteuid() == 0, 'certificate manager requires root')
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
        if stop.wait(CHECK_INTERVAL):
            break
    return 0


if __name__ == '__main__':
    sys.exit(main())
