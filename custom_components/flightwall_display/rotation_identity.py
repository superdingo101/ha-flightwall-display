"""Private HA identity for future authenticated CA-rotation acknowledgments.

This module has no network endpoints and does not authorize a CA switch. The
certificate service must separately pin the public key and verify fresh,
single-use challenges before this evidence can be used.
"""
from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import stat
from uuid import UUID

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from homeassistant.core import CoreState, HomeAssistant
from homeassistant.helpers.storage import Store

from .const import DOMAIN

_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX32 = re.compile(r"[0-9a-f]{32}")
_DOMAIN_SEPARATOR = b"FlightWall HA CA rotation acknowledgment v1\x00"
_REGISTRATION_DOMAIN = b"FlightWall HA identity registration v1\x00"
_MAX_CHALLENGE_NS = 60_000_000_000
_OBSERVED = ("display_id", "bridge_epoch", "roots", "active_ca_sha256", "leaf_sha256")
_CHALLENGE_KEYS = frozenset({
    "version", "purpose", "phase", "nonce", "display_id", "bridge_epoch", "boot_id",
    "owner_id", "roots", "active_ca_sha256", "leaf_sha256", "created_monotonic_ns",
    "expires_monotonic_ns",
})


def _uuid(value, version=None):
    try:
        return type(value) is str and str(UUID(value, version=version)) == value
    except ValueError:
        return False


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _decode_key(value):
    if type(value) is not str or re.fullmatch(r"[A-Za-z0-9_-]{43}", value) is None:
        raise ValueError("Invalid stored HA rotation identity")
    try:
        raw = base64.b64decode(value + "=", altchars=b"-_", validate=True)
    except ValueError:
        raise ValueError("Invalid stored HA rotation identity") from None
    if len(raw) != 32 or _b64(raw) != value:
        raise ValueError("Invalid stored HA rotation identity")
    return raw


def _stored_record_matches(path, store_key, expected):
    """Read a private HA storage record directly, bypassing HA's cache."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or
                    before.st_nlink != 1 or stat.S_IMODE(before.st_mode) & 0o077 or
                    not 0 < before.st_size <= 32768):
                return False
            raw = os.read(fd, 32769)
            after = os.fstat(fd)
            if (len(raw) != before.st_size or
                    (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                    (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)):
                return False
        finally:
            os.close(fd)

        def unique_pairs(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError("duplicate storage key")
                result[key] = value
            return result

        envelope = json.loads(raw, object_pairs_hook=unique_pairs,
                              parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid number")))
        return (type(envelope) is dict and type(envelope.get("version")) is int and
                envelope["version"] == 1 and envelope.get("key") == store_key and
                envelope.get("data") == expected)
    except (OSError, ValueError, TypeError, RecursionError):
        return False


def evidence_bytes(challenge, observed, display_id):
    """Bind a bounded challenge to the exact locally verified HA observation.

    Gateway monotonic timestamps are checked structurally here. Their actual
    freshness must be checked on the gateway, where that clock is meaningful.
    """
    if (type(challenge) is not dict or set(challenge) != _CHALLENGE_KEYS or
            type(observed) is not dict or set(observed) != set(_OBSERVED) or
            type(challenge["version"]) is not int or challenge["version"] != 1 or
            challenge["purpose"] != "ha_ca_rotation" or challenge["phase"] not in ("before", "after") or
            not _uuid(display_id, 4) or challenge["display_id"] != display_id or
            not _uuid(challenge["bridge_epoch"], 4) or not _uuid(challenge["boot_id"]) or
            type(challenge["owner_id"]) is not str or _HEX32.fullmatch(challenge["owner_id"]) is None or
            type(challenge["nonce"]) is not str or _HEX64.fullmatch(challenge["nonce"]) is None or
            type(challenge["roots"]) is not list or len(challenge["roots"]) != 2 or
            any(type(root) is not str or _HEX64.fullmatch(root) is None for root in challenge["roots"]) or
            challenge["roots"] != sorted(set(challenge["roots"])) or
            type(challenge["active_ca_sha256"]) is not str or
            challenge["active_ca_sha256"] not in challenge["roots"] or
            type(challenge["leaf_sha256"]) is not str or _HEX64.fullmatch(challenge["leaf_sha256"]) is None or
            type(challenge["created_monotonic_ns"]) is not int or
            type(challenge["expires_monotonic_ns"]) is not int or
            not 0 <= challenge["created_monotonic_ns"] < challenge["expires_monotonic_ns"] <= 2**63 - 1 or
            challenge["expires_monotonic_ns"] - challenge["created_monotonic_ns"] > _MAX_CHALLENGE_NS or
            any(observed[key] != challenge[key] for key in _OBSERVED)):
        raise ValueError("Invalid or mismatched HA rotation challenge")
    return _DOMAIN_SEPARATOR + json.dumps(challenge, sort_keys=True, separators=(",", ":"),
                                          ensure_ascii=True).encode("ascii")


class RotationIdentity:
    """Persist one HA-only signing key per config entry, without silent replacement."""

    def __init__(self, hass: HomeAssistant, entry_id: str, display_id: str):
        if not _uuid(display_id, 4) or type(entry_id) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", entry_id):
            raise ValueError("Invalid HA rotation identity scope")
        self._hass = hass
        self._display_id = display_id
        self._store = Store(hass, 1, f"{DOMAIN}_rotation_identity_{entry_id}", private=True,
                            atomic_writes=True)
        # Reloads may briefly create two coordinator objects for one entry.
        # Share the creation lock so they cannot persist different keys.
        locks = hass.data.setdefault(f"{DOMAIN}_rotation_identity_locks", {})
        self._lock = locks.setdefault(entry_id, asyncio.Lock())
        self._key = None

    async def _load_key(self):
        async with self._lock:
            if self._hass.state is CoreState.stopping:
                raise ValueError("HA is stopping")
            if self._key is not None:
                return self._key
            existed = await self._hass.async_add_executor_job(os.path.lexists, self._store.path)
            saved = await self._store.async_load()
            if saved is None:
                if existed or await self._hass.async_add_executor_job(os.path.lexists, self._store.path):
                    raise ValueError("Existing HA rotation identity could not be loaded")
                raw = Ed25519PrivateKey.generate().private_bytes(
                    serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                    serialization.NoEncryption(),
                )
                saved = {"display_id": self._display_id, "private_key": _b64(raw)}
                await self._store.async_save(saved)
                if (self._hass.state is CoreState.stopping or
                        not await self._hass.async_add_executor_job(
                            _stored_record_matches, self._store.path, self._store.key, saved)):
                    raise ValueError("HA rotation identity was not saved")
            if (type(saved) is not dict or set(saved) != {"display_id", "private_key"} or
                    saved["display_id"] != self._display_id):
                raise ValueError("Stored HA rotation identity belongs to another enrollment")
            key = Ed25519PrivateKey.from_private_bytes(_decode_key(saved["private_key"]))
            if self._hass.state is CoreState.stopping:
                raise ValueError("HA is stopping")
            self._key = key
            return key

    async def async_sign(self, challenge, current_observation):
        """Sign only an exact current observation; no switch is performed.

        The caller supplies a synchronous, HA-owned observation provider. It
        must expose only freshly verified TLS/status evidence; this method
        rechecks it after the potentially asynchronous identity-store write.
        """
        if not callable(current_observation):
            raise ValueError("A current HA observation is required")
        evidence_bytes(challenge, current_observation(), self._display_id)
        key = await self._load_key()
        raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
        expected = {"display_id": self._display_id, "private_key": _b64(raw)}
        if (self._hass.state is CoreState.stopping or
                not await self._hass.async_add_executor_job(
                    _stored_record_matches, self._store.path, self._store.key, expected)):
            raise ValueError("HA rotation identity is no longer safely stored")
        if self._hass.state is CoreState.stopping:
            raise ValueError("HA is stopping")
        payload = evidence_bytes(challenge, current_observation(), self._display_id)
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return {"public_key": _b64(public), "signature": _b64(key.sign(payload))}

    async def async_registration(self, active_ca):
        """Prove possession of the persisted identity for an existing CA enrollment."""
        if type(active_ca) is not str or _HEX64.fullmatch(active_ca) is None:
            raise ValueError("Invalid existing CA fingerprint")
        key = await self._load_key()
        raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                serialization.NoEncryption())
        expected = {"display_id": self._display_id, "private_key": _b64(raw)}
        if (self._hass.state is CoreState.stopping or
                not await self._hass.async_add_executor_job(
                    _stored_record_matches, self._store.path, self._store.key, expected) or
                self._hass.state is CoreState.stopping):
            raise ValueError("HA rotation identity is no longer safely stored")
        public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        record = {"version": 1, "display_id": self._display_id,
                  "active_ca_sha256": active_ca, "public_key": _b64(public)}
        payload = _REGISTRATION_DOMAIN + json.dumps(record, sort_keys=True, separators=(",", ":"),
                                                      ensure_ascii=True).encode("ascii")
        return {**record, "signature": _b64(key.sign(payload))}
