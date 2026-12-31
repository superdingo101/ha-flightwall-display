"""Respond to a bounded, local CA-trust challenge after verified HTTPS."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time
from uuid import UUID

ROOT_UID = 0
CHALLENGE = 'rotation-challenge.json'
RECEIPT = 'rotation-attestation.json'
MAX_BYTES = 4096
MAX_CHALLENGE_NS = 60_000_000_000
REFRESH_NS = 2_000_000_000
_HEX64 = re.compile(r'[0-9a-f]{64}')
_HEX32 = re.compile(r'[0-9a-f]{32}')


def _private(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if not (stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
                (before.st_uid, before.st_gid) == (ROOT_UID, ROOT_UID) and
                stat.S_IMODE(before.st_mode) == 0o600 and 0 < before.st_size <= MAX_BYTES):
            raise ValueError('invalid rotation state file')
        data = os.read(fd, MAX_BYTES + 1)
        after = os.fstat(fd)
        if (len(data) != before.st_size or
                (before.st_dev, before.st_ino, before.st_size, before.st_ctime_ns) !=
                (after.st_dev, after.st_ino, after.st_size, after.st_ctime_ns)):
            raise ValueError('rotation state changed during read')
        return data
    finally:
        os.close(fd)


def _json(data):
    def pairs(entries):
        result = {}
        for key, value in entries:
            if key in result:
                raise ValueError('duplicate rotation state key')
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid number')))


def _uuid(value):
    try:
        return type(value) is str and str(UUID(value)) == value
    except ValueError:
        return False


class RotationAttestor:
    """Refresh verified receipts for an active nonce; never initiate requests."""

    def __init__(self, state_dir, display_id, *, boot_id=None, clock=time.monotonic_ns):
        self.state = Path(state_dir)
        self.display_id = display_id
        self.boot_id = (Path('/proc/sys/kernel/random/boot_id').read_text().strip()
                        if boot_id is None else boot_id)
        if not _uuid(self.boot_id) or not _uuid(display_id):
            raise ValueError('invalid rotation identity')
        self.clock = clock
        self.last_nonce = None
        self.last_issued_ns = None

    def observe(self, status, context, peer_leaf):
        info = self.state.lstat()
        if not (stat.S_ISDIR(info.st_mode) and (info.st_uid, info.st_gid) == (ROOT_UID, ROOT_UID)
                and stat.S_IMODE(info.st_mode) == 0o700):
            raise ValueError('invalid rotation state directory')
        try:
            challenge_bytes = _private(self.state / CHALLENGE)
        except FileNotFoundError:
            return
        request = _json(challenge_bytes)
        keys = {'version', 'nonce', 'display_id', 'boot_id', 'owner_id', 'roots',
                'leaf_sha256', 'active_ca_sha256', 'created_monotonic_ns',
                'expires_monotonic_ns'}
        if (type(request) is not dict or set(request) != keys or type(request['version']) is not int
                or request['version'] != 1 or type(request['nonce']) is not str
                or _HEX64.fullmatch(request['nonce']) is None or request['display_id'] != self.display_id
                or request['boot_id'] != self.boot_id or type(request['roots']) is not list
                or len(request['roots']) != 2 or any(type(root) is not str or _HEX64.fullmatch(root) is None
                                                     for root in request['roots'])
                or request['roots'] != sorted(set(request['roots']))
                or type(request['leaf_sha256']) is not str
                or _HEX64.fullmatch(request['leaf_sha256']) is None
                or type(request['active_ca_sha256']) is not str
                or request['active_ca_sha256'] not in request['roots']
                or type(request['owner_id']) is not str or _HEX32.fullmatch(request['owner_id']) is None
                or type(request['created_monotonic_ns']) is not int
                or type(request['expires_monotonic_ns']) is not int
                or not 0 <= request['created_monotonic_ns'] < request['expires_monotonic_ns']
                or request['expires_monotonic_ns'] - request['created_monotonic_ns'] > MAX_CHALLENGE_NS):
            raise ValueError('invalid rotation challenge')
        now = self.clock()
        if (type(now) is not int or
                not request['created_monotonic_ns'] <= now <= request['expires_monotonic_ns']):
            raise ValueError('expired rotation challenge')
        if (request['nonce'] == self.last_nonce and self.last_issued_ns is not None and
                0 <= now - self.last_issued_ns < REFRESH_NS):
            return
        roots = sorted(hashlib.sha256(cert).hexdigest() for cert in context.get_ca_certs(binary_form=True))
        tls = status.get('tls') if type(status) is dict else None
        if (type(status) is not dict or status.get('id') != self.display_id or not _uuid(status.get('epoch'))
                or roots != request['roots'] or type(peer_leaf) is not bytes
                or hashlib.sha256(peer_leaf).hexdigest() != request['leaf_sha256']
                or type(tls) is not dict or tls.get('reload_ok') is not True
                or tls.get('trusted_ca_sha256') != roots
                or tls.get('active_ca_sha256') != request['active_ca_sha256']):
            return
        owner = _private(self.state / 'owner-id').decode('ascii')
        if _HEX32.fullmatch(owner) is None or owner != request['owner_id']:
            raise ValueError('invalid routing ownership')
        receipt = {'version': 1, 'nonce': request['nonce'], 'display_id': self.display_id,
                   'boot_id': self.boot_id, 'roots': roots, 'leaf_sha256': request['leaf_sha256'],
                   'active_ca_sha256': tls['active_ca_sha256'], 'bridge_epoch': status['epoch'],
                   'owner_id': owner, 'issued_monotonic_ns': now}
        payload = (json.dumps(receipt, sort_keys=True, separators=(',', ':')) + '\n').encode()
        target = self.state / RECEIPT
        pending = self.state / ('.' + RECEIPT + '.pending')
        if target.exists() or target.is_symlink():
            _private(target)
        if pending.exists() or pending.is_symlink():
            info = pending.lstat()
            if not (stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and
                    (info.st_uid, info.st_gid) == (ROOT_UID, ROOT_UID) and
                    stat.S_IMODE(info.st_mode) == 0o600 and info.st_size <= MAX_BYTES):
                raise ValueError('invalid pending rotation receipt')
            pending.unlink()
        fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'wb') as out:
            out.write(payload)
            out.flush()
            os.fsync(out.fileno())
        if _private(self.state / CHALLENGE) != challenge_bytes:
            raise ValueError('rotation challenge changed')
        os.replace(pending, target)
        directory = os.open(self.state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
        self.last_nonce = request['nonce']
        self.last_issued_ns = now
