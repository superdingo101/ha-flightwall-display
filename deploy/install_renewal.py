#!/usr/bin/env python3
"""Install reviewed host renewal tools and enable the daily timer after activation.

This does not install, start or stop either companion container.
"""
from __future__ import annotations

import http.client
import os
from pathlib import Path
import stat
import subprocess
import sys

import certificates as certs
import renewal
import stage

TOOLS = Path('/usr/local/lib/flightwall-display')
UNITS = Path('/etc/systemd/system')
FILES = ('stage.py', 'certificates.py', 'renewal.py')
SERVICE = 'flightwall-certificate-renewal.service'
TIMER = 'flightwall-certificate-renewal.timer'
ROOT_UID = 0


def checked_directory(path, mode=None):
    certs.safe_path(path)
    info = path.lstat()
    certs.require(stat.S_ISDIR(info.st_mode) and info.st_uid == ROOT_UID and info.st_gid == ROOT_UID
                  and not info.st_mode & 0o022 and
                  (mode is None or stat.S_IMODE(info.st_mode) == mode),
                  'unsafe install directory')


def validate_destination(path, content):
    if path.exists() or path.is_symlink():
        info = path.lstat()
        certs.require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                      info.st_uid == ROOT_UID and info.st_gid == ROOT_UID and
                      stat.S_IMODE(info.st_mode) == 0o644 and
                      stage.read_file(path, 131072) == content,
                      'existing renewal file differs; use reviewed upgrade procedure')
        return False
    return True


def prepare(source, *, extra=()):
    """Install exact host files without starting or enabling the timer.

    Caller serializes lifecycle/certificate operations. No container actions.
    """
    checked_directory(TOOLS.parent)
    checked_directory(UNITS)
    if TOOLS.exists() or TOOLS.is_symlink():
        checked_directory(TOOLS, 0o755)
    # Check all destinations before writing any. Do not replace existing
    # different installation scripts or unrelated unit files.
    wanted = {TOOLS / name: stage.read_file(source / name, 131072) for name in (*FILES, *extra)}
    wanted.update({UNITS / name: stage.read_file(source / name, 32768)
                   for name in (SERVICE, TIMER)})
    todo = {path: data for path, data in wanted.items() if validate_destination(path, data)}
    for unit in (SERVICE, TIMER):
        if UNITS / unit in todo:
            loaded = stage.command('/usr/bin/systemctl', 'list-unit-files', '--no-legend',
                                   '--no-pager', unit).decode().strip()
            certs.require(not loaded, 'conflicting systemd unit')
    if not TOOLS.exists():
        TOOLS.mkdir(mode=0o755)
        TOOLS.chmod(0o755)
    for path, content in todo.items():
        stage.write(path, content, 0o644)
    certs.fsync_directory(TOOLS)
    certs.fsync_directory(TOOLS.parent)
    certs.fsync_directory(UNITS)
    stage.command('/usr/bin/systemctl', 'daemon-reload')

def install(source):
    root = renewal.ROOT
    certs.safe_path(root)
    with certs.certificate_guard():
        # Stage-only and stopped companions never implicitly get a timer.
        data, network = certs.read_snapshot(root, root)
        certs.verify_pki(root, network, check_time=True)
        renewal.probe(root, network, data, renewal.fingerprint(certs.cert_path(root)))
        prepare(source)
    # The timer may run immediately on enable. Release certificate lock
    # before systemd activation; it has no dependency starting containers.
    stage.command('/usr/bin/systemctl', 'enable', '--now', TIMER)
    stage.command('/usr/bin/systemctl', 'is-active', '--quiet', TIMER)
    print('Daily certificate renewal timer active. Existing companion and HA enrollment unchanged.')


def main():
    try:
        certs.require(os.geteuid() == 0, 'run as authorized gateway administrator')
        os.umask(0o077)
        install(Path(__file__).resolve().parent)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError,
            http.client.HTTPException):
        print('Renewal timer installation not completed. Existing differing files were not '
              'overwritten. Inspect systemd status before retrying. No containers or routes changed.',
              file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
