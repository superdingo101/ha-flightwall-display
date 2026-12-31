"""HA-only rotation identity and signed observation boundaries."""
from __future__ import annotations

import asyncio
import base64
import os
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from homeassistant.core import CoreState
from homeassistant.util.file import WriteError

from custom_components.flightwall_display.rotation_identity import RotationIdentity, evidence_bytes


@pytest.fixture
def hass_storage():
    """Exercise the real HA storage files rather than the default memory mock."""
    return {}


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
    simultaneous_reload = RotationIdentity(hass, entry_id, challenge["display_id"])
    first, concurrent = await asyncio.gather(identity.async_sign(challenge, lambda: observed),
                                             simultaneous_reload.async_sign(challenge, lambda: observed))
    assert first == concurrent
    public = Ed25519PublicKey.from_public_bytes(_decode(first["public_key"]))
    public.verify(_decode(first["signature"]), evidence_bytes(challenge, observed, challenge["display_id"]))
    with pytest.raises(InvalidSignature):
        public.verify(_decode(first["signature"]), evidence_bytes(
            {**challenge, "nonce": "f" * 64}, observed, challenge["display_id"]))
    reloaded = RotationIdentity(hass, entry_id, challenge["display_id"])
    assert await reloaded.async_sign(challenge, lambda: observed) == first
    with patch.object(hass, "state", CoreState.stopping):
        with pytest.raises(ValueError, match="stopping"):
            await identity.async_sign(challenge, lambda: observed)
    saved = await identity._store.async_load()
    await identity._store.async_save({**saved, "private_key": "invalid"})
    # An in-memory cache must not conceal the changed on-disk identity.
    with patch.object(identity._store, "async_load", return_value=saved):
        with pytest.raises(ValueError, match="no longer safely stored"):
            await identity.async_sign(challenge, lambda: observed)


async def test_identity_refuses_silent_write_failure_or_replacement(hass):
    challenge, observed = _fixture()
    entry_id = uuid4().hex
    identity = RotationIdentity(hass, entry_id, challenge["display_id"])
    with patch.object(identity._store, "_async_write_data", side_effect=WriteError("simulated")):
        with pytest.raises(ValueError, match="not saved"):
            await identity.async_sign(challenge, lambda: observed)
    proof = await identity.async_sign(challenge, lambda: observed)
    saved = await identity._store.async_load()
    foreign, foreign_observed = _fixture()
    other = RotationIdentity(hass, entry_id, foreign["display_id"])
    with pytest.raises(ValueError, match="another enrollment"):
        await other.async_sign(foreign, lambda: foreign_observed)
    assert await identity._store.async_load() == saved
    assert await RotationIdentity(hass, entry_id, challenge["display_id"]).async_sign(challenge, lambda: observed) == proof


async def test_corrupt_saved_identity_is_not_replaced(hass):
    challenge, observed = _fixture()
    entry_id = uuid4().hex
    identity = RotationIdentity(hass, entry_id, challenge["display_id"])
    corrupt = {"display_id": challenge["display_id"], "private_key": "invalid"}
    await identity._store.async_save(corrupt)
    with pytest.raises(ValueError, match="Invalid stored"):
        await identity.async_sign(challenge, lambda: observed)
    assert await identity._store.async_load() == corrupt


async def test_unreadable_existing_identity_is_not_regenerated(hass):
    challenge, observed = _fixture()
    identity = RotationIdentity(hass, uuid4().hex, challenge["display_id"])
    path = Path(identity._store.path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("not valid JSON")
    path.chmod(0o600)
    with patch.object(identity._store, "async_load", return_value=None):
        with pytest.raises(ValueError, match="could not be loaded"):
            await identity.async_sign(challenge, lambda: observed)
    assert path.read_text() == "not valid JSON"


async def test_identity_storage_symlink_is_never_trusted(hass):
    challenge, observed = _fixture()
    identity = RotationIdentity(hass, uuid4().hex, challenge["display_id"])
    await identity.async_sign(challenge, lambda: observed)
    path = Path(identity._store.path)
    target = path.with_name(path.name + "_saved")
    path.rename(target)
    path.symlink_to(target)
    with pytest.raises(ValueError, match="no longer safely stored"):
        await identity.async_sign(challenge, lambda: observed)
    assert path.is_symlink()


async def test_observation_is_rechecked_after_identity_storage(hass):
    challenge, observed = _fixture()
    identity = RotationIdentity(hass, uuid4().hex, challenge["display_id"])
    original_save = identity._store.async_save

    async def save_then_change(record):
        await original_save(record)
        observed["bridge_epoch"] = str(uuid4())

    with patch.object(identity._store, "async_save", side_effect=save_then_change):
        with pytest.raises(ValueError, match="mismatched"):
            await identity.async_sign(challenge, lambda: observed)
    observed["bridge_epoch"] = challenge["bridge_epoch"]
    proof = await identity.async_sign(challenge, lambda: observed)
    assert set(proof) == {"public_key", "signature"}


async def test_ha_signature_verifies_in_offline_certificate_service(hass, tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "deploy"))
    import compose_pki as pki

    challenge, observed = _fixture()
    identity = RotationIdentity(hass, uuid4().hex, challenge["display_id"])
    signed = await identity.async_sign(challenge, lambda: observed)
    request = {key: value for key, value in challenge.items()
               if key not in {"purpose", "phase", "bridge_epoch"}}
    pki_dir, state_dir = tmp_path / "pki", tmp_path / "state"
    (pki_dir / "installation").mkdir(parents=True, mode=0o700)
    state_dir.mkdir(mode=0o700)
    (pki_dir / "rotation-candidate").mkdir(mode=0o700)
    request_path = state_dir / pki.ROTATION_CHALLENGE
    request_path.write_bytes(pki.json_bytes(request))
    request_path.chmod(0o600)
    pin = pki_dir / "installation/ha-identity.pub"
    pin.write_text(signed["public_key"] + "\n")
    pin.chmod(0o600)
    controller = {"nonce": challenge["nonce"], "bridge_epoch": challenge["bridge_epoch"],
                  "issued_monotonic_ns": 101}
    evidence = {"challenge": challenge, **signed}
    with patch.object(pki, "ROOT_UID", os.getuid()), \
            patch.object(pki, "verify_rotation_controller", return_value=controller):
        result = await hass.async_add_executor_job(
            pki.verify_ha_rotation_evidence, pki_dir, tmp_path, tmp_path, state_dir, {}, evidence
        )
        assert result == controller
        altered = {**evidence, "signature": _b64_for_test(b"x" * 64)}
        with pytest.raises(ValueError):
            await hass.async_add_executor_job(
                pki.verify_ha_rotation_evidence, pki_dir, tmp_path, tmp_path, state_dir, {}, altered
            )


async def test_registration_pins_only_original_ha_identity(hass, tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "deploy"))
    import compose_pki as pki

    challenge, _ = _fixture()
    identity = RotationIdentity(hass, uuid4().hex, challenge["display_id"])
    registration = await identity.async_registration(challenge["active_ca_sha256"])
    installation = tmp_path / "installation"
    installation.mkdir(mode=0o700)
    record = installation / "identity.json"
    record.write_bytes(pki.json_bytes({"network": {}, "display_id": challenge["display_id"]}))
    record.chmod(0o600)
    (installation / "ca.pem").write_bytes(b"synthetic certificate")
    (installation / "ca.pem").chmod(0o444)
    with patch.object(pki, "ROOT_UID", os.getuid()), \
         patch.object(pki, "_certificate_sha256", return_value=challenge["active_ca_sha256"]):
        await hass.async_add_executor_job(pki.pin_ha_identity, tmp_path, {}, registration)
        await hass.async_add_executor_job(pki.pin_ha_identity, tmp_path, {}, registration)
        other = RotationIdentity(hass, uuid4().hex, challenge["display_id"])
        other_registration = await other.async_registration(challenge["active_ca_sha256"])
        with pytest.raises(ValueError):
            await hass.async_add_executor_job(pki.pin_ha_identity, tmp_path, {}, other_registration)
        with pytest.raises(ValueError):
            await hass.async_add_executor_job(pki.pin_ha_identity, tmp_path, {},
                                              {**registration, "signature": _b64_for_test(b"x" * 64)})
    assert (installation / "ha-identity.pub").read_text().strip() == registration["public_key"]


def _b64_for_test(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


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
