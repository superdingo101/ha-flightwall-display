"""Bounded local mailbox for authenticated HA rotation traffic.

The bridge owns only this mailbox, never certificate authority material.
The certificate service validates every message before acting on it.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import tempfile

MAX_BYTES = 4096


class RotationExchange:
    def __init__(self, mailbox: Path, challenge: Path, *, root_uid=0):
        self.mailbox = mailbox
        self.challenge_path = challenge
        self.root_uid = root_uid
        self._check_directory()

    def _check_directory(self):
        info = self.mailbox.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or
                info.st_gid != os.getegid() or stat.S_IMODE(info.st_mode) != 0o700):
            raise ValueError('invalid rotation mailbox')

    def _published(self, path):
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return None
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or
                    before.st_uid != self.root_uid or stat.S_IMODE(before.st_mode) != 0o444 or
                    not 0 < before.st_size <= MAX_BYTES):
                raise ValueError('invalid rotation challenge')
            raw = os.read(fd, MAX_BYTES + 1)
            after = os.fstat(fd)
            if (len(raw) != before.st_size or before.st_ino != after.st_ino or
                    before.st_ctime_ns != after.st_ctime_ns):
                raise ValueError('rotation challenge changed')
            value = json.loads(raw)
            if type(value) is not dict:
                raise ValueError('invalid rotation challenge')
            return value
        finally:
            os.close(fd)

    def challenge(self):
        return self._published(self.challenge_path)

    def identity(self):
        return self._published(self.challenge_path.with_name('rotation-identity.json'))

    def publish(self, name, payload):
        if name not in ('registration', 'acknowledgment') or type(payload) is not dict:
            raise ValueError('invalid rotation message')
        raw = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')
        if not 0 < len(raw) <= MAX_BYTES:
            raise ValueError('invalid rotation message size')
        self._check_directory()
        fd, filename = tempfile.mkstemp(prefix='.message-', dir=self.mailbox)
        try:
            with os.fdopen(fd, 'wb') as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(filename, self.mailbox / (name + '.json'))
            parent = os.open(self.mailbox, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(parent)
            finally:
                os.close(parent)
        finally:
            try:
                os.unlink(filename)
            except FileNotFoundError:
                pass
