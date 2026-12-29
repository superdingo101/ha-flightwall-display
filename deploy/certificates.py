#!/usr/bin/env python3
"""Offline certificate maintenance for the standard FlightWall Compose layout.

No container start/stop, image pulls, routing edits or vendor requests. All
mutations require absent companion containers, an idle gateway, and a
root-private staged root. The previous complete tree remains private and
available for explicit TLS-only recovery.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import ctypes
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile

import stage

ROOT_UID = 0
BRIDGE_UID = stage.BRIDGE_UID
DAY = 86400
TLS = frozenset(('pki/ca.key', 'pki/ca.pem', 'routing/ca.pem',
                 'bridge/tls/key.pem', 'bridge/tls/cert.pem', 'bridge/ca.pem'))
DIRECTORIES = {'': 0o700, 'bridge': 0o755, 'bridge/tls': 0o755, 'routing': 0o700,
               'pki': 0o700, 'state': 0o700}
# Exact supported layout. Do not follow links, copy unrelated files or
# silently replace an installation that is not from the standard installer.
FILES = {
    '.env': (0o600, False, 1024), 'compose.yaml': (0o444, False, 32768),
    'bridge/bridge.json': (0o444, False, 8192),
    'bridge/token': (0o600, True, 256), 'bridge/tls/key.pem': (0o600, True, 32768),
    'bridge/tls/cert.pem': (0o444, False, 32768), 'bridge/ca.pem': (0o444, False, 32768),
    'routing/routing.json': (0o600, False, 8192),
    'routing/token': (0o600, False, 256), 'routing/ca.pem': (0o444, False, 32768),
    'pki/ca.key': (0o600, False, 32768), 'pki/ca.pem': (0o444, False, 32768),
}
OPTIONAL = {'state/owner-id': (0o600, False, 32)}
GUARD = '\0flightwall-routing-controller-v1'
CERT_GUARD = '\0flightwall-certificate-maintenance-v1'
RECOVERY_PREFIX = '.tls-recovery-'


def require(ok, message):
    stage.require(ok, message)


def safe_path(path):
    require(path.is_absolute() and path != Path('/') and stage.SAFE_PATH.fullmatch(str(path))
            and path.resolve() == path, 'unsafe maintenance path')
    for parent in path.parents:
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == ROOT_UID
                and not info.st_mode & 0o022, 'unsafe maintenance ancestors')


def check_mounts(path):
    # Moving a mount point or a tree with nested mounts is not supported.
    # Decode mountinfo's octal path escapes (including spaces).
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        mount = Path(re.sub(r'\\([0-7]{3})', lambda m: chr(int(m[1], 8)), line.split()[4]))
        require(not mount.is_relative_to(path), 'maintenance tree contains a mount')


def read_snapshot(path, active_root):
    """Bound and validate the exact layout, identity and scope of a tree."""
    for name, mode in DIRECTORIES.items():
        info = (path / name).lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == ROOT_UID
                and info.st_gid == ROOT_UID and stat.S_IMODE(info.st_mode) == mode,
                'invalid maintenance directory')
    specs = dict(FILES)
    if (path / 'state/owner-id').exists() or (path / 'state/owner-id').is_symlink():
        specs.update(OPTIONAL)
    for name in DIRECTORIES:
        expected = {Path(entry).name for entry in [*DIRECTORIES, *specs]
                    if entry and Path(entry).parent == Path(name)}
        require({p.name for p in (path / name).iterdir()} == expected,
                'unrecognized maintenance layout')
    data = {}
    for name, (mode, bridge_owned, limit) in specs.items():
        file = path / name
        info = file.lstat()
        owner = BRIDGE_UID if bridge_owned else ROOT_UID
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                info.st_uid == owner and info.st_gid == owner and
                stat.S_IMODE(info.st_mode) == mode, 'invalid maintenance file')
        data[name] = stage.read_file(file, limit)
    if 'state/owner-id' in data:
        require(re.fullmatch(rb'[0-9a-f]{32}', data['state/owner-id']), 'invalid routing owner ID')
    env = data['.env'].decode('ascii').splitlines()
    require(len(env) == 2 and env[0].startswith('FLIGHTWALL_VERSION=') and
            stage.VERSION.fullmatch(env[0].split('=', 1)[1]) and
            env[1] == f'FLIGHTWALL_ROOT={active_root}', 'invalid staged environment')
    b = stage.strict_json(data['bridge/bridge.json'])
    r = stage.strict_json(data['routing/routing.json'])
    require(type(b) is dict and type(r) is dict, 'invalid configuration')
    token = data['bridge/token'].decode('ascii').strip()
    require(data['bridge/token'] == data['routing/token'], 'enrollment tokens differ')
    display_id, label, _ = stage.enrollment(b['display_id'], b['label'], token)
    network = stage.network_settings(r['interface'], r['device'], r['listener'], r['control'],
                                     r['device_port'], r['control_port'])
    require(r == dict(**network, display_id=display_id, api_hostname=stage.API_HOST,
                      ca_file='/config/ca.pem', token_file='/config/token'),
            'unexpected routing configuration')
    require(b == dict(display_id=display_id, label=label, device_source=network['device'],
                      device_bind=network['listener'], control_bind=network['control'],
                      device_port=network['device_port'], control_port=network['control_port'],
                      token_file='/config/token', tls_cert='/config/tls/cert.pem',
                      tls_key='/config/tls/key.pem', tls_ca='/config/ca.pem'), 'unexpected bridge configuration')
    require(data['routing/ca.pem'] == data['pki/ca.pem'] == data['bridge/ca.pem'], 'CA copies differ')
    return data, network


def cert_path(path):
    return path / 'bridge/tls/cert.pem'


def ca_path(path):
    return path / 'pki/ca.pem'


def valid_for(path, seconds):
    try:
        stage.openssl('x509', '-in', path, '-noout', '-checkend', str(seconds))
    except subprocess.CalledProcessError:
        return False
    return True


def verify_pki(path, network, *, check_time):
    ca, cert = ca_path(path), cert_path(path)
    # No-time verification allows recovery when the previous credential
    # has expired, but not arbitrary keys or a certificate for another IP.
    no_time = () if check_time else ('-no_check_time',)
    stage.openssl('verify', *no_time, '-check_ss_sig', '-CAfile', ca, ca)
    stage.openssl('verify', *no_time, '-purpose', 'sslserver', '-verify_ip',
                  network['control'], '-CAfile', ca, cert)
    for public, private in ((ca, path / 'pki/ca.key'), (cert, path / 'bridge/tls/key.pem')):
        require(stage.openssl('x509', '-in', public, '-pubkey', '-noout') ==
                stage.openssl('pkey', '-in', private, '-passin', 'pass:', '-pubout'),
                'certificate/private key mismatch')


def fsync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sync_tree(path):
    # OpenSSL-created files also need syncing before exchanging directories.
    for directory in reversed(tuple(DIRECTORIES)):
        for file in (path / directory).iterdir():
            if file.is_file():
                fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
        fsync_directory(path / directory)
    fsync_directory(path.parent)


def exchange(left, right):
    # Linux-only: a single atomic directory exchange, no sequence of
    # certificate/key renames that could leave a split generation.
    fn = getattr(ctypes.CDLL(None, use_errno=True), 'renameat2', None)
    require(fn is not None, 'atomic directory exchange unavailable')
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    if fn(-100, os.fsencode(left), -100, os.fsencode(right), 2) != 0:
        errno = ctypes.get_errno()
        raise OSError(errno, 'atomic directory exchange failed')


@contextmanager
def certificate_guard():
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as guard:
        guard.bind(CERT_GUARD)
        yield


@contextmanager
def maintenance_guard():
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as guard:
        # Same abstract host-namespace lock as the routing controller.
        # All container lifecycle commands must be serialized separately
        # by the administrator; old lab scripts are unsupported here.
        guard.bind(GUARD)
        yield


def no_container_mounts(root):
    # Reject another container mounting the standard tree, even if it
    # is not labeled as this Compose project. Only inspect mount metadata.
    ids = stage.command('/usr/bin/docker', 'ps', '-aq', '--no-trunc').decode('ascii').splitlines()
    for container in ids:
        require(re.fullmatch(r'[0-9a-f]{64}', container), 'invalid Docker container metadata')
        mounts = stage.strict_json(stage.command('/usr/bin/docker', 'inspect', '--format',
                                                 '{{json .Mounts}}', container))
        require(type(mounts) is list, 'invalid Docker mount metadata')
        for mount in mounts:
            require(type(mount) is dict and type(mount.get('Source')) is str,
                    'invalid Docker mount entry')
            # tmpfs mounts have no host source.
            if mount.get('Type') == 'tmpfs' and not mount['Source']:
                continue
            require(Path(mount['Source']).is_absolute(), 'invalid Docker mount source')
            source = Path(mount['Source']).resolve()
            require(not source.is_relative_to(root) and not root.is_relative_to(source),
                    'another container mounts the maintenance tree')

def offline_preflight(root, network):
    check_mounts(root)
    stage.preflight(network)  # no compose containers, listeners, or FW tables
    no_container_mounts(root)


def copy_generation(candidate, data):
    for name, mode in DIRECTORIES.items():
        directory = candidate / name
        if name:
            directory.mkdir(mode=mode)
        directory.chmod(mode)
    for name, value in data.items():
        mode, bridge_owned, _ = FILES.get(name) or OPTIONAL[name]
        path = candidate / name
        stage.write(path, value, mode)
        owner = BRIDGE_UID if bridge_owned else ROOT_UID
        os.chown(path, owner, owner)


def recovery_material(root, source, data, network):
    require(source.parent == root.parent and
            re.fullmatch(re.escape(root.name + RECOVERY_PREFIX) + '[A-Za-z0-9_-]{8}', source.name),
            'select an exact retained sibling recovery directory')
    safe_path(source)
    check_mounts(source)
    no_container_mounts(source)
    old, old_network = read_snapshot(source, root)
    require(old_network == network and all(old[n] == data[n] for n in
            ('bridge/bridge.json', 'routing/routing.json', 'bridge/token', 'routing/token')),
            'recovery enrollment/scope does not match')
    verify_pki(source, network, check_time=True)
    require(valid_for(cert_path(source), 0) and valid_for(ca_path(source), 0), 'recovery credential expired')
    # Retain *current* image version, compose, and routing ownership state;
    # never replay an old generation of those settings.
    return {name: old[name] for name in TLS}


def maintain(root, action, *, source=None, force=False, confirm_ca=False):
    require(action in ('renew', 'rotate-ca', 'rollback'), 'invalid maintenance action')
    safe_path(root)
    with certificate_guard(), maintenance_guard():
        data, network = read_snapshot(root, root)
        verify_pki(root, network, check_time=False)
        offline_preflight(root, network)
        if action == 'renew':
            require(valid_for(ca_path(root), 366 * DAY), 'CA rotation required before a full leaf renewal')
            if not force and valid_for(cert_path(root), 30 * DAY):
                verify_pki(root, network, check_time=True)
                print('Leaf renewal not yet due (more than 30 days remain). No changes.')
                return None
        if action == 'rotate-ca':
            require(confirm_ca, 'CA rotation requires explicit trust-change approval')
        replacement = recovery_material(root, source, data, network) if action == 'rollback' else {}
        ca_changed = action == 'rotate-ca' or (action == 'rollback' and replacement['pki/ca.pem'] != data['pki/ca.pem'])
        require(not ca_changed or confirm_ca, 'CA-changing recovery requires explicit trust-change approval')
        if action == 'rollback':
            require(any(data[n] != replacement[n] for n in TLS), 'selected credentials already active')
        # Create a sibling on the same filesystem. If interrupted before
        # exchange the active root is intact; after exchange this same
        # private sibling contains the previous complete generation.
        candidate = Path(tempfile.mkdtemp(prefix=root.name + RECOVERY_PREFIX, dir=root.parent))
        attempted_exchange = False
        try:
            material = {name: value for name, value in data.items()
                        if action == 'rollback' or name not in
                        (TLS if action == 'rotate-ca' else {'bridge/tls/key.pem', 'bridge/tls/cert.pem'})}
            material.update(replacement)
            copy_generation(candidate, material)
            if action == 'rotate-ca':
                stage.generate_ca(candidate / 'pki')
                stage.write(candidate / 'routing/ca.pem', ca_path(candidate).read_bytes(), 0o444)
                stage.write(candidate / 'bridge/ca.pem', ca_path(candidate).read_bytes(), 0o444)
            if action != 'rollback':
                stage.generate_leaf(candidate / 'pki', candidate / 'bridge/tls', network['control'])
                os.chown(candidate / 'bridge/tls/key.pem', BRIDGE_UID, BRIDGE_UID)
            new, _ = read_snapshot(candidate, root)
            require(all(new[n] == value for n, value in data.items() if n not in TLS),
                    'non-TLS configuration changed')
            require(action != 'renew' or new['pki/ca.pem'] == data['pki/ca.pem'],
                    'renewal changed CA')
            verify_pki(candidate, network, check_time=True)
            sync_tree(candidate)
            # Recheck offline conditions and the active snapshot as late
            # as possible. Do not run concurrent Compose/admin commands.
            offline_preflight(root, network)
            require(read_snapshot(root, root)[0] == data, 'active configuration changed during maintenance')
            print(f'Private recovery generation: {candidate}', flush=True)
            attempted_exchange = True
            exchange(root, candidate)
            fsync_directory(root.parent)
        finally:
            # Never remove either generation once an exchange was
            # attempted: an interruption could occur after the syscall.
            if not attempted_exchange:
                shutil.rmtree(candidate)
        print('TLS generation updated; existing enrollment, image version and routing state preserved.')
        print('HA trust update required before activation.' if ca_changed else
              'Existing HA CA trust unchanged.')
        print('Services remain down. No container or network changes performed.')
        return candidate


def status(root):
    safe_path(root)
    _, network = read_snapshot(root, root)
    verify_pki(root, network, check_time=False)
    for role, path in (('Local CA', ca_path(root)), ('Server leaf', cert_path(root))):
        print(role + ':')
        print(stage.openssl('x509', '-in', path, '-noout', '-dates', '-fingerprint', '-sha256').decode('ascii').strip())
    print('CA rotation due: ' + ('NO' if valid_for(ca_path(root), 366 * DAY) else 'YES'))
    print('Leaf renewal due: ' + ('NO' if valid_for(cert_path(root), 30 * DAY) else 'YES'))
    # Public metadata only. Never print token or private key.
    try:
        verify_pki(root, network, check_time=True)
    except subprocess.CalledProcessError:
        print('Current TLS chain: INVALID OR EXPIRED')
        return 1
    print('Current TLS chain: PASS')
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('status', 'renew', 'rotate-ca', 'rollback'))
    parser.add_argument('--root', type=Path, default=Path('/var/lib/flightwall-display'))
    parser.add_argument('--from-backup', type=Path)
    parser.add_argument('--force', action='store_true', help='renew leaf before the 30-day window')
    parser.add_argument('--confirm-ca-change', action='store_true',
                        help='explicitly approve new HA trust requirements')
    args = parser.parse_args(argv)
    try:
        require(os.geteuid() == 0, 'run as authorized gateway administrator')
        os.umask(0o077)
        require(bool(args.from_backup) == (args.action == 'rollback'), 'rollback requires --from-backup')
        require(not args.force or args.action == 'renew', 'force applies only to leaf renewal')
        require(not args.confirm_ca_change or args.action in ('rotate-ca', 'rollback'),
                'CA change approval is for CA rotation or rollback')
        if args.action == 'status':
            with certificate_guard():
                return status(args.root)
        maintain(args.root, args.action, source=args.from_backup, force=args.force,
                 confirm_ca=args.confirm_ca_change)
        return 0
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        print('Certificate maintenance stopped. Check the staged layout, certificate validity, '
              'offline gateway preflight and explicit approvals. If a recovery path was printed, '
              'retain both trees and inspect the active certificate with status before proceeding. '
              'No services started or routing changes made.', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
