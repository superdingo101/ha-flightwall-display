#!/usr/bin/env python3
"""Host-only online leaf renewal for an explicitly activated standard companion.

No Docker lifecycle, network rules, vendor requests or CA rotations.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import os
from pathlib import Path
import shutil
import ssl
import stat
import subprocess
import sys
import time
import uuid

import certificates as certs
import stage

ROOT = Path('/var/lib/flightwall-display')
PENDING_SUFFIX = '.leaf-renewal-pending'


def fingerprint(path):
    return hashlib.sha256(stage.openssl('x509', '-in', path, '-outform', 'DER')).digest()


def check_leaf(directory, root, network):
    info = directory.lstat()
    certs.require(stat.S_ISDIR(info.st_mode) and info.st_uid == certs.ROOT_UID and
                  info.st_gid == certs.ROOT_UID and stat.S_IMODE(info.st_mode) == 0o755 and
                  {p.name for p in directory.iterdir()} == {'cert.pem', 'key.pem'},
                  'invalid candidate TLS directory')
    for name, owner, mode in (('cert.pem', certs.ROOT_UID, 0o444),
                              ('key.pem', certs.BRIDGE_UID, 0o600)):
        info = (directory / name).lstat()
        certs.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                      info.st_uid == owner and info.st_gid == owner and
                      stat.S_IMODE(info.st_mode) == mode and 0 < info.st_size <= 32768,
                      'invalid candidate TLS file')
    cert, key = directory / 'cert.pem', directory / 'key.pem'
    stage.openssl('verify', '-purpose', 'sslserver', '-verify_ip', network['control'],
                  '-CAfile', certs.ca_path(root), cert)
    certs.require(stage.openssl('x509', '-in', cert, '-pubkey', '-noout') ==
                  stage.openssl('pkey', '-in', key, '-passin', 'pass:', '-pubout'),
                  'candidate key mismatch')
    return fingerprint(cert)


def probe(root, network, data, expected, *, require_reload_ok=True):
    """New CA/IP-verified TLS session, exact leaf pin, authenticated display status."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=str(certs.ca_path(root)))
    certs.require(len(context.get_ca_certs()) == 1, 'unexpected TLS trust store')
    cfg = stage.strict_json(data['bridge/bridge.json'])
    token = data['bridge/token'].decode('ascii').strip()
    conn = http.client.HTTPSConnection(network['control'], network['control_port'],
                                       timeout=5, context=context)
    try:
        conn.connect()
        certs.require(hashlib.sha256(conn.sock.getpeercert(binary_form=True)).digest() == expected,
                      'live leaf differs from expected generation')
        conn.request('GET', '/v1/displays/' + cfg['display_id'],
                     headers={'Authorization': 'Bearer ' + token, 'Accept': 'application/json',
                              'Connection': 'close'})
        response = conn.getresponse()
        certs.require(response.status == 200 and
                      response.headers.get_content_type() == 'application/json' and
                      response.headers.get('Content-Encoding', 'identity') == 'identity',
                      'authenticated status refused')
        payload = response.read(16385)
        certs.require(len(payload) <= 16384, 'oversized status')
        status = stage.strict_json(payload)
        certs.require(type(status) is dict, 'invalid status')
        tls = status.get('tls')
        certs.require(status.get('id') == cfg['display_id'] and
                      str(uuid.UUID(status['epoch'], version=4)) == status['epoch'] and
                      type(tls) is dict and type(tls.get('reload_ok')) is bool and
                      (tls['reload_ok'] or not require_reload_ok),
                      'live service lacks verified hot renewal or enrollment')
        return status['epoch']
    finally:
        conn.close()


def wait_probe(root, network, data, expected, epoch=None):
    # No retry of mutations. Only bounded read-only authentication.
    until = time.monotonic() + 20
    while True:
        try:
            observed = probe(root, network, data, expected)
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
            if time.monotonic() >= until:
                raise ValueError('live TLS verification failed') from None
            time.sleep(1)
        else:
            certs.require(epoch is None or epoch == observed, 'bridge restarted during renewal')
            return observed


def sync_pair(directory):
    for name in ('key.pem', 'cert.pem'):
        fd = os.open(directory / name, os.O_RDONLY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    certs.fsync_directory(directory)


def sync_exchange(root, pending):
    certs.exchange(root / 'bridge/tls', pending / 'tls')
    certs.fsync_directory(root / 'bridge')
    certs.fsync_directory(pending)


def validate_pending(pending):
    certs.safe_path(pending)
    certs.check_mounts(pending)
    info = pending.lstat()
    certs.require(stat.S_ISDIR(info.st_mode) and info.st_uid == certs.ROOT_UID and
                  info.st_gid == certs.ROOT_UID and stat.S_IMODE(info.st_mode) == 0o700,
                  'invalid renewal recovery directory')
    certs.require({p.name for p in pending.iterdir()} <= {'tls', 'server.csr', 'server.ext'},
                  'unrecognized renewal recovery contents')
    # A prior crash may have left incomplete generation files. Never follow
    # symlinks or remove unexpected files as part of recovery.
    for file in pending.rglob('*'):
        st = file.lstat()
        certs.require((file == pending / 'tls' and stat.S_ISDIR(st.st_mode) and
                       st.st_uid == certs.ROOT_UID and st.st_gid == certs.ROOT_UID) or
                      (file.name in ('cert.pem', 'key.pem', 'server.csr', 'server.ext') and
                       stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and
                       st.st_uid in (certs.ROOT_UID, certs.BRIDGE_UID) and
                       file.parent in (pending, pending / 'tls')),
                      'unsafe renewal recovery contents')


def remove_pending(pending):
    validate_pending(pending)
    shutil.rmtree(pending)
    certs.fsync_directory(pending.parent)


def recover_pending(root, pending, data, network, current):
    """A power loss may leave either pre-swap or post-swap files. Verify first."""
    validate_pending(pending)
    try:
        epoch = wait_probe(root, network, data, current)
    except ValueError:
        previous = check_leaf(pending / 'tls', root, network)
        certs.require(previous != current, 'identical recovery generation')
        # If the companion was deliberately stopped or the network is down,
        # retain both generations rather than changing the installation. Only
        # restore when the previous leaf is still actually served.
        probe(root, network, data, previous, require_reload_ok=False)
        sync_exchange(root, pending)
        epoch = wait_probe(root, network, data, previous)
        print('Interrupted renewal: previous live TLS generation verified.', flush=True)
    else:
        print('Interrupted renewal: current live TLS generation verified.', flush=True)
    remove_pending(pending)
    return epoch


def renew(root, *, force=False):
    certs.safe_path(root)
    with certs.certificate_guard():
        certs.check_mounts(root)
        data, network = certs.read_snapshot(root, root)
        certs.verify_pki(root, network, check_time=True)
        current = fingerprint(certs.cert_path(root))
        pending = root.with_name(root.name + PENDING_SUFFIX)
        if pending.exists() or pending.is_symlink():
            recover_pending(root, pending, data, network, current)
            data, network = certs.read_snapshot(root, root)
            current = fingerprint(certs.cert_path(root))
        certs.require(certs.valid_for(certs.ca_path(root), 366 * certs.DAY),
                      'CA rotation required before leaf renewal')
        # Never start a stopped/disabled installation. A timer may run
        # while the service is deliberately stopped: leave all files alone.
        if not force and certs.valid_for(certs.cert_path(root), 30 * certs.DAY):
            print('Certificate renewal not due. No changes.')
            return
        epoch = wait_probe(root, network, data, current)
        pending.mkdir(mode=0o700)
        attempted = False
        try:
            candidate = pending / 'tls'
            candidate.mkdir(mode=0o755)
            candidate.chmod(0o755)
            stage.generate_leaf(root / 'pki', candidate, network['control'], work=pending)
            os.chown(candidate / 'key.pem', certs.BRIDGE_UID, certs.BRIDGE_UID)
            expected = check_leaf(candidate, root, network)
            sync_pair(candidate)
            certs.fsync_directory(pending)
            certs.fsync_directory(pending.parent)
            # State owner-id may be created by routing; all other files
            # must be unchanged and the same bridge still authenticated.
            latest, _ = certs.read_snapshot(root, root)
            certs.require({k: v for k, v in latest.items() if k != 'state/owner-id'} ==
                          {k: v for k, v in data.items() if k != 'state/owner-id'},
                          'installation changed during certificate preparation')
            wait_probe(root, network, data, current, epoch)
            attempted = True
            sync_exchange(root, pending)
            wait_probe(root, network, data, expected, epoch)
        except BaseException:
            if attempted:
                # The syscall may have succeeded before an fsync error.
                # Identify which complete generation is on disk before
                # exchanging again; never overwrite uncertain material.
                actual = fingerprint(certs.cert_path(root))
                if actual == expected:
                    certs.require(check_leaf(pending / 'tls', root, network) == current,
                                  'previous TLS generation changed')
                    sync_exchange(root, pending)
                else:
                    certs.require(actual == current, 'uncertain active TLS generation')
                wait_probe(root, network, data, current)
                print('Renewal failed; previous live certificate verified.', flush=True)
            remove_pending(pending)
            raise
        remove_pending(pending)
        print('Leaf renewed and authenticated HTTPS verified; CA, message state and routing unchanged.')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--force', action='store_true', help='explicit early renewal test')
    args = parser.parse_args(argv)
    try:
        certs.require(os.geteuid() == 0, 'run as authorized gateway administrator')
        os.umask(0o077)
        renew(args.root, force=args.force)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError,
            http.client.HTTPException):
        print('Automatic renewal not completed. Check service availability, certificate status '
              'and any private pending recovery directory. No services started or routing changed.',
              file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
