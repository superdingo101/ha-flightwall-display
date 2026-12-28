#!/usr/bin/env python3
"""Bounded standard Compose companion trial on the authorized Linux gateway.

Stages remain offline. This command pulls reviewed prebuilt images only,
arms an independent systemd rollback, and starts a non-restarting trial.
No permanent startup, firmware changes, vendor proxy or credential removal.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
import errno
import fcntl
import http.client
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time

import certificates as certs
import install_renewal as installer
import renewal
import stage

ROOT = renewal.ROOT
STATE = ROOT.with_name('flightwall-display-lifecycle')
PROJECT = 'flightwall-display'
SERVICES = ('bridge', 'routing')
PREFIX = 'ghcr.io/superdingo101/flightwall-'
DIGEST = re.compile(r'sha256:[0-9a-f]{64}')
REVISION = re.compile(r'[0-9a-f]{40}')
NONCE = re.compile(r'[0-9a-f]{32}')
ID = re.compile(r'[0-9a-f]{64}')
EXTRA = ('companion.py', 'install_renewal.py', 'compose.yaml',
         installer.SERVICE, installer.TIMER)
ERRORS = (OSError, ValueError, KeyError, TypeError, RecursionError,
          subprocess.SubprocessError, http.client.HTTPException)
require = certs.require


def docker(*args, timeout=20):
    return stage.command('/usr/bin/docker', *args, timeout=timeout)


def systemctl(*args, timeout=20):
    return stage.command('/usr/bin/systemctl', *args, timeout=timeout)


def compose(*args, timeout=90):
    return docker('compose', '--project-name', PROJECT, '--project-directory',
                  str(ROOT), '--env-file', str(ROOT / '.env'), '-f',
                  str(ROOT / 'compose.yaml'), *args, timeout=timeout)


def clean_environment():
    # Root's Docker login (if any) is allowed, but inherited remote contexts,
    # Compose profiles, env files, tag overrides and Python paths are not.
    os.environ.clear()
    os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', HOME='/root',
                      LANG='C', DOCKER_HOST='unix:///var/run/docker.sock',
                      DOCKER_CONFIG='/root/.docker')


def check_docker():
    info = stage.strict_json(docker('info', '--format', '{{json .}}'))
    options = info['SecurityOptions']
    require(info['OSType'] == 'linux' and type(options) is list and
            not any('rootless' in s or 'userns' in s for s in options),
            'rootful local Linux Docker without user remapping required')
    docker_root = Path(info['DockerRootDir'])
    require(docker_root.is_absolute(), 'invalid Docker data root')
    require(all(shutil.disk_usage(path).free >= 512 * 1024 * 1024
                for path in (ROOT.parent, docker_root)),
            'at least 512 MiB free on configuration and Docker filesystems required')


@contextmanager
def lifecycle_lock():
    certs.safe_path(STATE)
    try:
        STATE.mkdir(mode=0o700)
    except FileExistsError:
        pass
    installer.checked_directory(STATE, 0o700)
    certs.check_mounts(STATE)
    fd = os.open(STATE / 'lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == certs.ROOT_UID and
                st.st_gid == certs.ROOT_UID and st.st_nlink == 1 and
                stat.S_IMODE(st.st_mode) == 0o600, 'invalid lifecycle lock')
        # Timer waits for an interrupted/finishing startup. All external
        # operations are bounded; lock is released automatically on death.
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)


def version(data):
    return data['.env'].decode('ascii').splitlines()[0].split('=', 1)[1]


def image_ref(service, tag):
    return PREFIX + service + ':' + tag


def inspect_images(tag, revision, digests):
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
    require(arch is not None and REVISION.fullmatch(revision) and
            set(digests) == set(SERVICES) and
            all(DIGEST.fullmatch(v) for v in digests.values()),
            'explicit candidate source and both manifest digests required')
    ids = {}
    for service in SERVICES:
        image = stage.strict_json(docker('image', 'inspect', image_ref(service, tag)))
        require(type(image) is list and len(image) == 1, 'ambiguous image metadata')
        image = image[0]
        require(image['Os'] == 'linux' and image['Architecture'] == arch and
                DIGEST.fullmatch(image['Id']) and
                PREFIX + service + '@' + digests[service] in image['RepoDigests'] and
                image['Config']['Labels']['org.opencontainers.image.revision'] == revision,
                'image digest, source or architecture differs from reviewed candidate')
        ids[service] = image['Id']
    return ids


def unit_properties(unit):
    keys = ('FragmentPath', 'DropInPaths', 'ActiveState', 'UnitFileState')
    raw = systemctl('show', '--all', '--no-pager', *(f'--property={k}' for k in keys),
                    unit).decode().splitlines()
    values = dict(line.split('=', 1) for line in raw)
    require(set(values) == set(keys) and len(raw) == len(keys), 'incomplete systemd metadata')
    return values


def owned_units(source, *, inactive=False):
    result = {}
    for name in (installer.SERVICE, installer.TIMER):
        require(not installer.validate_destination(installer.UNITS / name,
                    stage.read_file(source / name, 32768)), 'renewal unit not installed')
        props = unit_properties(name)
        require(props['FragmentPath'] == str(installer.UNITS / name) and
                not props['DropInPaths'], 'renewal unit overridden')
        # The trial must never own a previously enabled timer.
        require(props['UnitFileState'] == ('disabled' if name == installer.TIMER else 'static'),
                'renewal unit has unexpected enablement')
        if inactive:
            require(props['ActiveState'] == 'inactive', 'renewal unit is already active')
        result[name] = props
    return result


def marker_path():
    return STATE / 'trial.json'


def read_marker():
    path = marker_path()
    if not path.exists() and not path.is_symlink():
        return None
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
            info.st_uid == certs.ROOT_UID and info.st_gid == certs.ROOT_UID and
            stat.S_IMODE(info.st_mode) == 0o600, 'invalid trial marker')
    entry = stage.strict_json(stage.read_file(path, 4096))
    require(type(entry) is dict and set(entry) == {'nonce', 'tag', 'images', 'seconds'} and
            NONCE.fullmatch(entry['nonce']) and stage.VERSION.fullmatch(entry['tag']) and
            type(entry['seconds']) is int and 300 <= entry['seconds'] <= 1800 and
            type(entry['images']) is dict and set(entry['images']) == set(SERVICES) and
            all(DIGEST.fullmatch(v) for v in entry['images'].values()), 'invalid trial receipt')
    return entry


def timer_name(entry):
    return 'flightwall-companion-trial-' + entry['nonce']


def arm(entry, seconds):
    stage.command('/usr/bin/systemd-run', '--unit=' + timer_name(entry),
                  '--on-active=' + str(seconds) + 's',
                  '--timer-property=AccuracySec=1s',
                  '--property=Type=oneshot', '--property=TimeoutStartSec=10min',
                  '/usr/bin/python3', '-B', '-E', '-s',
                  str(installer.TOOLS / 'companion.py'), 'rollback',
                  '--nonce', entry['nonce'])
    systemctl('is-active', '--quiet', timer_name(entry) + '.timer')


def members(entry, *, starting=False):
    ids = docker('ps', '-aq', '--no-trunc', '--filter',
                 'label=com.docker.compose.project=' + PROJECT).decode().splitlines()
    result = {}
    for cid in ids:
        require(ID.fullmatch(cid), 'invalid container ID')
        info = stage.strict_json(docker('inspect', '--type=container', cid))
        require(type(info) is list and len(info) == 1, 'ambiguous container')
        info = info[0]
        labels = info['Config']['Labels']
        service = labels.get('com.docker.compose.service')
        expected = {'bridge': {(str(ROOT / 'bridge'), '/config', False)},
                    'routing': {(str(ROOT / 'routing'), '/config', False),
                                (str(ROOT / 'state'), '/state', True)}}
        mounts = info['Mounts']
        require(service in SERVICES and service not in result and info['Id'] == cid and
                labels.get('com.docker.compose.project') == PROJECT and
                labels.get('com.docker.compose.project.working_dir') == str(ROOT) and
                labels.get('com.docker.compose.project.config_files') == str(ROOT / 'compose.yaml') and
                labels.get('com.docker.compose.oneoff', '').lower() == 'false' and
                info['Config']['Image'] == image_ref(service, entry['tag']) and
                info['Image'] == entry['images'][service] and
                info['HostConfig']['NetworkMode'] == 'host' and
                len(mounts) == len(expected[service]) and
                all(m['Type'] == 'bind' for m in mounts) and
                {(m['Source'], m['Destination'], m['RW']) for m in mounts} == expected[service],
                'unexpected Compose project member; no unverified container touched')
        if starting:
            require(info['HostConfig']['RestartPolicy']['Name'] in ('no', ''),
                    'trial must not restart automatically')
            if service == 'routing':
                require(info['Config']['Cmd'] == ['--config', '/config/routing.json',
                        '--state-dir', '/state', '--duration', str(entry['seconds'])],
                        'routing trial lifetime not verified')
        result[service] = info
    return result


def owned_table(*, idle=False, remove=False):
    certs.safe_path(ROOT / 'state')
    installer.checked_directory(ROOT / 'state', 0o700)
    owner = ROOT / 'state/owner-id'
    tables = stage.strict_json(stage.command('/usr/sbin/nft', '-j', 'list', 'tables'))['nftables']
    if not owner.exists() and not owner.is_symlink():
        require(not idle and not any(t.get('table', {}).get('name', '').startswith('flightwall_lab_')
                                    for t in tables), 'routing ownership unavailable')
        return False
    info = owner.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
            info.st_uid == certs.ROOT_UID and info.st_gid == certs.ROOT_UID and
            stat.S_IMODE(info.st_mode) == 0o600, 'invalid routing ownership file')
    ident = stage.read_file(owner, 32).decode('ascii')
    require(NONCE.fullmatch(ident), 'invalid routing ownership ID')
    table = 'flightwall_lab_' + ident[:16]
    named = [t['table'] for t in tables if t.get('table', {}).get('name') == table]
    if not named:
        require(not idle, 'routing controller not ready')
        return False
    require(len(named) == 1 and named[0]['family'] == 'ip', 'ambiguous route table')
    objects = stage.strict_json(stage.command('/usr/sbin/nft', '-j', 'list', 'table',
                                              'ip', table))['nftables']
    markers = [obj['chain'] for obj in objects if obj.get('chain', {}).get('name') ==
               'owner_' + ident[16:]]
    require(len(markers) == 1 and markers[0]['family'] == 'ip' and
            markers[0]['table'] == table and 'hook' not in markers[0], 'unproved route ownership')
    if idle:
        targets = [obj['set'] for obj in objects if obj.get('set', {}).get('name') == 'active_targets']
        require(len(targets) == 1 and not targets[0].get('elem') and
                not any(obj.get('element', {}).get('name') == 'active_targets' for obj in objects),
                'routing lease is not idle')
    if remove:
        stage.command('/usr/sbin/nft', 'delete', 'table', 'ip', table)
        require(not owned_table(), 'owned route table still present')
    return True


def wait_ready(entry, data, network):
    renewal.wait_probe(ROOT, network, data, renewal.fingerprint(certs.cert_path(ROOT)))
    deadline = time.monotonic() + 20
    while True:
        current = members(entry, starting=True)
        require(set(current) == set(SERVICES) and all(m['State']['Running'] for m in current.values()),
                'companion exited during startup')
        try:
            owned_table(idle=True)
            return
        except ValueError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(1)


def remove_member(entry, service):
    current = members(entry)
    if service not in current:
        return
    cid = current[service]['Id']
    # Stop both restart policy and process by removing the exact verified
    # container. No Compose down/orphan-removal or Docker-wide cleanup.
    if current[service]['State']['Running'] or current[service]['State'].get('Restarting'):
        docker('stop', '--time', '20', cid, timeout=40)
    current = members(entry)
    require(service in current and current[service]['Id'] == cid and
            not current[service]['State']['Running'], 'container changed during stop')
    docker('rm', cid)


@contextmanager
def certificate_guard_until(deadline):
    """Wait for a running manual/automatic renewal without killing its bridge."""
    with ExitStack() as stack:
        while True:
            try:
                stack.enter_context(certs.certificate_guard())
            except OSError as exc:
                if exc.errno != errno.EADDRINUSE or time.monotonic() >= deadline:
                    raise
                time.sleep(min(1, max(0, deadline - time.monotonic())))
            else:
                break
        yield


def cleanup(entry, source):
    # Stop the routing process first, irrespective of certificate health.
    remove_member(entry, 'routing')
    deadline = time.monotonic() + 320
    # If renewal metadata is unexpected, still stop the verified bridge
    # after obtaining the certificate transaction lock.
    # Leave the marker and report incomplete cleanup rather than deleting
    # unknown systemd units or certificate generations.
    try:
        # Even if route-table verification fails, stop the bridge and
        # retain the receipt for explicit investigation.
        with certs.maintenance_guard():
            owned_table(remove=True)
        owned_units(source)
        systemctl('stop', installer.TIMER)
        while unit_properties(installer.SERVICE)['ActiveState'] not in ('inactive', 'failed'):
            require(time.monotonic() < deadline, 'renewal still running')
            time.sleep(1)
    finally:
        # A manual early renewal may not be a systemd service. Keep the
        # bridge alive until the shared certificate lock is free; native
        # routing is already restored. If waiting fails, retain the receipt.
        with certificate_guard_until(deadline):
            remove_member(entry, 'bridge')
    with certs.certificate_guard():
        require(not members(entry), 'trial containers remain')
        certs.no_container_mounts(ROOT)
        require(not owned_table(), 'trial table remains')
        require(unit_properties(installer.TIMER)['ActiveState'] == 'inactive',
                'renewal timer remains active')
        marker_path().unlink()
        certs.fsync_directory(STATE)
    print('Trial cleanup verified: own containers/table removed; credentials retained. '
          'Native routing available for new connections; actual flights not asserted.', flush=True)


def trial(source, args):
    require(300 <= args.seconds <= 1800, 'trial duration must be 300-1800 seconds')
    require(REVISION.fullmatch(args.revision) and
            all(DIGEST.fullmatch(d) for d in (args.bridge_digest, args.routing_digest)),
            'explicit reviewed SHA and manifest digests required')
    require(read_marker() is None, 'existing trial receipt; stop or recover first')
    check_docker()
    certs.safe_path(ROOT)
    with certs.certificate_guard(), certs.maintenance_guard():
        data, network = certs.read_snapshot(ROOT, ROOT)
        require(data['compose.yaml'] == stage.read_file(source / 'compose.yaml', 32768),
                'staged Compose differs from reviewed source')
        pending = ROOT.with_name(ROOT.name + renewal.PENDING_SUFFIX)
        require(not pending.exists() and not pending.is_symlink(),
                'pending certificate recovery requires review')
        certs.verify_pki(ROOT, network, check_time=True)
        certs.require(certs.valid_for(certs.cert_path(ROOT), 86400), 'renew leaf offline before trial')
        certs.offline_preflight(ROOT, network)
        certs.no_container_mounts(STATE)
    digests = dict(bridge=args.bridge_digest, routing=args.routing_digest)
    tag = version(data)
    print('Pulling explicitly tagged prebuilt images; no local build.', flush=True)
    compose('pull', timeout=600)
    images = inspect_images(tag, args.revision, digests)
    check_docker()
    with certs.certificate_guard(), certs.maintenance_guard():
        require(certs.read_snapshot(ROOT, ROOT)[0] == data, 'staged configuration changed')
        certs.offline_preflight(ROOT, network)
        certs.no_container_mounts(STATE)
        installer.prepare(source, extra=EXTRA)
        owned_units(source, inactive=True)
        entry = dict(nonce=secrets.token_hex(16), tag=tag, images=images, seconds=args.seconds)
        stage.write_json(marker_path(), entry, 0o600)
        certs.fsync_directory(STATE)
        # No starting or even creating containers until rollback is armed.
        arm(entry, args.seconds)
        print('Independent rollback armed; trial will not survive reboot.', flush=True)
        require(inspect_images(tag, args.revision, digests) == images, 'image changed before create')
        # Do not persist a third .env key or inherit a caller override.
        os.environ['FLIGHTWALL_TRIAL_SECONDS'] = str(args.seconds)
        try:
            compose('create', '--pull', 'never', '--no-build')
        finally:
            os.environ.pop('FLIGHTWALL_TRIAL_SECONDS', None)
        current = members(entry, starting=True)
        require(set(current) == set(SERVICES) and
                not any(m['State']['Running'] for m in current.values()), 'unexpected startup state')
        # Release routing guard before starting the controller.
    compose('start')
    wait_ready(entry, data, network)
    owned_units(source, inactive=True)
    systemctl('start', installer.TIMER)
    systemctl('is-active', '--quiet', installer.TIMER)
    systemctl('is-active', '--quiet', timer_name(entry) + '.timer')
    print('Standard Compose trial ready; authenticated TLS and idle route verified. '
          'Renewal timer started (not enabled). Use disposable HA only.', flush=True)
    print('Early stop: sudo /usr/bin/python3 -B -E -s '
          + str(installer.TOOLS / 'companion.py') + ' stop', flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    start = sub.add_parser('trial', help='pull reviewed images and start a bounded trial')
    start.add_argument('--revision', required=True)
    start.add_argument('--bridge-digest', required=True)
    start.add_argument('--routing-digest', required=True)
    start.add_argument('--seconds', type=int, default=900)
    sub.add_parser('status')
    sub.add_parser('renew', help='explicit early leaf renewal during a trial')
    sub.add_parser('stop')
    rollback = sub.add_parser('rollback')
    rollback.add_argument('--nonce', required=True)
    args = parser.parse_args(argv)
    try:
        require(os.geteuid() == 0, 'run as the authorized gateway administrator')
        clean_environment()
        os.umask(0o077)
        source = Path(__file__).resolve().parent
        with ExitStack() as certificate_operation:
            with lifecycle_lock():
                entry = read_marker()
                if args.action == 'trial':
                    try:
                        trial(source, args)
                    except ERRORS:
                        # Only this transaction may be rolled back. A failure
                        # before marker creation must not touch any existing service.
                        if entry is None and (created := read_marker()) is not None:
                            cleanup(created, installer.TOOLS)
                        raise
                elif args.action == 'status':
                    print('No recorded trial.' if entry is None else
                          'Recorded trial; verified project members: ' +
                          (', '.join(sorted(members(entry))) or 'none'))
                elif args.action == 'renew':
                    require(entry is not None, 'no recorded trial')
                    current = members(entry, starting=True)
                    require(set(current) == set(SERVICES) and
                            all(m['State']['Running'] for m in current.values()),
                            'trial is no longer running')
                    # Hand off from lifecycle lock to the certificate lock:
                    # rollback can stop routing immediately but cannot remove
                    # the bridge until this certificate transaction releases it.
                    certs.safe_path(ROOT)
                    certificate_operation.enter_context(certs.certificate_guard())
                elif entry is not None and (args.action == 'stop' or entry['nonce'] == args.nonce):
                    cleanup(entry, installer.TOOLS)
                else:
                    print('No matching trial; nothing changed.')
            if args.action == 'renew':
                renewal._renew_locked(ROOT, force=True)
    except ERRORS:
        print('Lifecycle operation not completed. Check recorded trial, rollback timer and '
              'container/systemd status. Do not run an old lab script or delete credentials. '
              'Any kernel target lease is short-lived.', file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
