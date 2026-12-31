"""HA-only rotation identity and signed observation boundaries."""
from __future__ import annotations

import asyncio
import base64
from unittest.mock import patch
from uuid import uuid4

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from homeassistant.util.file import WriteError

from custom_components.flightwall_display.rotation_identity import RotationIdentity, evidence_bytes


def _decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _fixture():
    display = str(uuid4())
    challenge = {
        "version": 1, "purpose": "ha_ca_rotation", "phase": "before", "nonce": "a" * 64,
        "display_id": display, "bridge_epoch": str(uuid4()), "boot_id": str(uuid4()),
        "owner_id": "b" * 32, "roots": ["c" * 64, "d" * 64],
        "active_ca_sha256": "c" * 64, "leaf_sha256": "e" * 64,
        "created_monotonic_ns": 100, "expires_monotonic_ns": 30_000_000_100,
    }
    observed = {key: challenge[key] for key in (
        "display_id", "bridge_epoch", "roots", "active_ca_sha256", "leaf_sha256")}
    return challenge, observed


async def test_identity_is_saved_once_and_signs_exact_observation(hass):
    challenge, observed = _fixture()
    entry_id = uuid4().hex
    identity = RotationIdentity(hass, entry_id, challenge["display_id"])
    first, concurrent = await asyncio.gather(identity.async_sign(challenge, observed),
                                             identity.async_sign(challenge, observed))
    assert first == concurrent
    public = Ed25519PublicKey.from_public_bytes(_decode(first["public_key"]))
    public.verify(_decode(first["signature"]), evidence_bytes(challenge, observed, challenge["display_id"]))
    with pytest.raises(InvalidSignature):
        public.verify(_decode(first["signature"]), evidence_bytes(
            {**challenge, "nonce": "f" * 64}, observed, challenge["display_id"]))
    reloaded = RotationIdentity(hass, entry_id, challenge["display_id"])
    assert await reloaded.async_sign(challenge, observed) == first


async def test_identity_refuses_silent_write_failure_or_replacement(hass):
    challenge, observed = _fixture()
    entry_id = uuid4().hex
    identity = RotationIdentity(hass, entry_id, challenge["display_id"])
    with patch.object(identity._store, "_async_write_data", side_effect=WriteError("simulated")):
        with pytest.raises(ValueError, match="not saved"):
            await identity.async_sign(challenge, observed)
    proof = await identity.async_sign(challenge, observed)
    saved = await identity._store.async_load()
    foreign, foreign_observed = _fixture()
    other = RotationIdentity(hass, entry_id, foreign["display_id"])
    with pytest.raises(ValueError, match="another enrollment"):
        await other.async_sign(foreign, foreign_observed)
    assert await identity._store.async_load() == saved
    assert await RotationIdentity(hass, entry_id, challenge["display_id"]).async_sign(challenge, observed) == proof


@pytest.mark.parametrize("change", [
    {"version": True}, {"purpose": "other"}, {"phase": "unknown"}, {"nonce": "x" * 64},
    {"bridge_epoch": "invalid"}, {"boot_id": "invalid"}, {"owner_id": "A" * 32},
    {"roots": ["c" * 64, "c" * 64]}, {"roots": ["d" * 64, "c" * 64]},
    {"active_ca_sha256": "f" * 64}, {"leaf_sha256": "e" * 63},
    {"created_monotonic_ns": True}, {"expires_monotonic_ns": 60_000_000_101},
    {"unexpected": True},
])
def test_malformed_or_inconsistent_challenge_is_rejected(change):
    challenge, observed = _fixture()
    with pytest.raises(ValueError):
        evidence_bytes({**challenge, **change}, observed, challenge["display_id"])


@pytest.mark.parametrize("field", ["display_id", "bridge_epoch", "roots", "active_ca_sha256", "leaf_sha256"])
def test_observation_must_match_challenge(field):
    challenge, observed = _fixture()
    observed[field] = None
    with pytest.raises(ValueError):
        evidence_bytes(challenge, observed, challenge["display_id"])
