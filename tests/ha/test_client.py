"""Adversarial local API and TLS verification with independently authored fixtures."""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
from ipaddress import IPv4Address
import os
import ssl
from uuid import uuid4
from unittest.mock import patch

import aiohttp
from aiohttp import web
from aiohttp.test_utils import TestServer
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import pytest
import pytest_socket

from custom_components.flightwall_display.client import (
    BridgeClient, BridgeError, BridgeIncompatible, BridgeUnavailable, additive_rotation_context,
    bridge_tls_context, normalize_endpoint, replacement_rotation_context, single_ca_context,
)
from flightwall_bridge.server import Enrollment, make_apps
from flightwall_bridge.rotation_exchange import RotationExchange

TOKEN = "x" * 43


async def test_custom_heading_rejects_legacy_bridge_without_mutating():
    from unittest.mock import AsyncMock

    async with aiohttp.ClientSession() as session:
        client = BridgeClient(session, "http://127.0.0.1:18081", TOKEN)
        client.status = AsyncMock(return_value={"capabilities": {}, "epoch": str(uuid4()), "revision": 0})
        client._request = AsyncMock()
        with pytest.raises(BridgeIncompatible, match="does not support"):
            await client.show(str(uuid4()), "TEST", "", 30, headline="HOME")
        client._request.assert_not_awaited()


@pytest.mark.parametrize("headline", ["", " ", "A" * 15, "ß", "bad!", 1])
async def test_custom_heading_invalid_input_never_requests(headline):
    from unittest.mock import AsyncMock

    async with aiohttp.ClientSession() as session:
        client = BridgeClient(session, "http://127.0.0.1:18081", TOKEN)
        client._request = AsyncMock()
        with pytest.raises(ValueError):
            await client.show(str(uuid4()), "TEST", "", 30, headline=headline)
        client._request.assert_not_awaited()


@pytest.fixture(autouse=True)
def loopback_only():
    pytest_socket.enable_socket()
    pytest_socket.socket_allow_hosts(["127.0.0.1"], allow_unix_socket=True)


@pytest.mark.parametrize("endpoint", [
    "http://192.168.0.1:8080", "https://8.8.8.8", "http://0.0.0.0",
    "https://localhost", "https://user:pass@127.0.0.1", "http://127.0.0.1:",
    "https://127.0.0.1/path", "https://127.0.0.1?", "https://127.0.0.1#",
    "https://169.254.169.254", "https://[::1]", "http://127.0.0.1:65536",
])
def test_reject_unsafe_or_ambiguous_endpoint(endpoint):
    with pytest.raises(ValueError, match="private IPv4"):
        normalize_endpoint(endpoint)


@pytest.mark.parametrize(("endpoint", "normalized"), [
    ("http://127.0.0.1:18081/", "http://127.0.0.1:18081"),
    ("https://192.168.1.2:18081", "https://192.168.1.2:18081"),
])
def test_normalize_explicit_local_endpoint(endpoint, normalized):
    assert normalize_endpoint(endpoint) == normalized


@pytest.mark.parametrize(("payload", "content_type"), [
    (b'{"api_version":1,"api_version":1,"ready":true}', "application/json"),
    (b'{"api_version":NaN,"ready":true}', "application/json"),
    (b'{"api_version":true,"ready":true}', "application/json"),
    (b'{"api_version":2,"ready":true}', "application/json"),
    (b'[]', "application/json"),
    (b'{"api_version":1,"ready":true}', "text/plain"),
    (b"x"*16385, "application/json"),
])
async def test_reject_malformed_health_replies(payload, content_type):
    app = web.Application()

    async def health(_):
        return web.Response(body=payload, content_type=content_type)

    app.router.add_get("/v1/health", health)
    async with TestServer(app) as server, aiohttp.ClientSession() as session:
        client = BridgeClient(session, str(server.make_url("/")), TOKEN)
        with pytest.raises(BridgeIncompatible):
            await client.discover()


async def test_never_follow_redirect_or_send_credentials_to_redirect_target():
    received = []
    target = web.Application()

    async def sink(request):
        received.append(request.headers.get("Authorization"))
        return web.json_response({"api_version": 1, "ready": True})

    target.router.add_get("/sink", sink)
    async with TestServer(target) as redirect_server:
        app = web.Application()

        async def health(_):
            raise web.HTTPFound(str(redirect_server.make_url("/sink")))

        app.router.add_get("/v1/health", health)
        async with TestServer(app) as server, aiohttp.ClientSession() as session:
            client = BridgeClient(session, str(server.make_url("/")), TOKEN)
            with pytest.raises(BridgeError, match="rejected"):
                await client.discover()
    assert received == []


def _certificates(tmp_path):
    """Build a short-lived test-only CA and IP SAN leaf. Do not alter system trust."""
    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Disposable test CA")])
    ca = (
        x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Local test bridge")]))
        .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("127.0.0.1"))]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    cert_path, key_path, ca_path = (tmp_path / n for n in ("leaf.pem", "key.pem", "ca.pem"))
    cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    key_path.chmod(0o600)
    ca_path.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path, ca_path


async def test_tls_verified_and_untrusted_certificate_rejected(tmp_path):
    cert, key, ca = _certificates(tmp_path)
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.minimum_version = ssl.TLSVersion.TLSv1_2
    server_context.load_cert_chain(cert, key)
    enrollment = Enrollment(str(uuid4()), "TLS lab", "127.0.0.1", TOKEN)
    control, _ = make_apps(enrollment)
    server = TestServer(control)
    await server.start_server(ssl=server_context)
    loop = asyncio.get_running_loop()
    original_handler = loop.get_exception_handler()
    expected_disconnects = []

    def handshake_handler(current_loop, ctx):
        if (ctx.get("message") == "Error on transport creation for incoming connection"
                and isinstance(ctx.get("exception"), ConnectionResetError)):
            expected_disconnects.append(ctx["exception"])
        elif original_handler is not None:
            original_handler(current_loop, ctx)
        else:
            current_loop.default_exception_handler(ctx)

    try:
        endpoint = str(server.make_url("/"))
        loop.set_exception_handler(handshake_handler)
        try:
            async with aiohttp.ClientSession() as session:
                with pytest.raises(BridgeUnavailable):
                    await BridgeClient(session, endpoint, TOKEN).discover()
            # Let the refused TLS handshake finish on the local server.
            await asyncio.sleep(0.05)
        finally:
            loop.set_exception_handler(original_handler)
        # Explicit CA scoped solely to this test client's SSL context. Verification stays on.
        context = bridge_tls_context(endpoint, ca.read_text())
        assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
        async with aiohttp.ClientSession() as session:
            client = BridgeClient(session, endpoint, TOKEN, context)
            assert (await client.discover())["id"] == enrollment.display_id
            receipt = await client.show(enrollment.display_id, "TLS TEST", "", 60)
            assert receipt["revision"] == 1
            assert (await client.status(enrollment.display_id))["desired_state"] == "message"
    finally:
        await server.close()


def test_automatic_rotation_only_adds_to_explicit_existing_trust(tmp_path):
    _, _, old_ca = _certificates(tmp_path)
    new_dir = tmp_path / "new"
    new_dir.mkdir()
    _, _, new_ca = _certificates(new_dir)
    retry_dir = tmp_path / "retry"
    retry_dir.mkdir()
    _, _, retry_ca = _certificates(retry_dir)
    old, new = old_ca.read_text(), new_ca.read_text()
    retry = retry_ca.read_text()
    endpoint = "https://127.0.0.1:18081"
    result = additive_rotation_context(endpoint, old, old + new)
    assert len(result.get_ca_certs(binary_form=True)) == 2
    old_hash = hashlib.sha256(ssl.PEM_cert_to_DER_cert(old)).hexdigest()
    assert [hashlib.sha256(cert).hexdigest() for cert in
            single_ca_context(endpoint, old + new, old_hash).get_ca_certs(binary_form=True)] == [old_hash]
    with pytest.raises(ValueError):
        single_ca_context(endpoint, old + new, "0" * 64)
    next_context = replacement_rotation_context(endpoint, old + new, old + retry, old_hash)
    assert len(next_context.get_ca_certs(binary_form=True)) == 2
    for offered, anchor in ((old + new, old_hash), (new + retry, old_hash),
                            (old + retry, "0" * 64)):
        with pytest.raises(ValueError):
            replacement_rotation_context(endpoint, old + new, offered, anchor)
    for current, offered in (("", old + new), (old, new), (old, old),
                             (old + new, old + new), (old, old + old),
                             (old, old + new + new)):
        with pytest.raises(ValueError):
            additive_rotation_context(endpoint, current, offered)
    with pytest.raises(ValueError):
        additive_rotation_context("http://127.0.0.1:18081", old, old + new)


async def test_rotation_offer_uses_existing_verified_connection(tmp_path):
    cert, key, ca = _certificates(tmp_path)
    new_dir = tmp_path / "replacement"
    new_dir.mkdir()
    _, _, new_ca = _certificates(new_dir)
    old, new = ca.read_text(), new_ca.read_text()
    offer = [old + new]
    server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_context.load_cert_chain(cert, key)
    enrollment = Enrollment(str(uuid4()), "TLS lab", "127.0.0.1", TOKEN)
    control, _ = make_apps(enrollment, tls_rotation_bundle=lambda: offer[0])
    server = TestServer(control)
    await server.start_server(ssl=server_context)
    try:
        endpoint = str(server.make_url("/"))
        context = bridge_tls_context(endpoint, old)
        async with aiohttp.ClientSession() as session:
            client = BridgeClient(session, endpoint, TOKEN, context)
            assert await client.rotation_offer(enrollment.display_id, old) == old + new
            offer[0] = new
            with pytest.raises(BridgeIncompatible):
                await client.rotation_offer(enrollment.display_id, old)
            offer[0] = None
            assert await client.rotation_offer(enrollment.display_id, old) is None
            with pytest.raises(BridgeIncompatible):
                await client.rotation_offer(enrollment.display_id, new)
            with pytest.raises(BridgeIncompatible):
                await client.rotation_offer("../health", old)
    finally:
        await server.close()


async def test_rotation_exchange_uses_authenticated_verified_tls(tmp_path):
    cert, key, ca = _certificates(tmp_path)
    mailbox = tmp_path / "mailbox"
    mailbox.mkdir(mode=0o700)
    challenge = tmp_path / "challenge"
    challenge.write_text('{"nonce":"example"}')
    challenge.chmod(0o444)
    exchange = RotationExchange(mailbox, challenge, root_uid=os.getuid())
    enrollment = Enrollment(str(uuid4()), "TLS exchange", "127.0.0.1", TOKEN)
    control, _ = make_apps(enrollment, rotation_exchange=exchange)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    server = TestServer(control)
    await server.start_server(ssl=context)
    try:
        endpoint = str(server.make_url("/"))
        async with aiohttp.ClientSession() as session:
            client = BridgeClient(session, endpoint, TOKEN, bridge_tls_context(endpoint, ca.read_text()))
            assert await client.rotation_challenge(enrollment.display_id) == {"nonce": "example"}
            assert await client.rotation_submit(enrollment.display_id, "registration", {"identity": "value"})
            assert (mailbox / "registration.json").read_text() == '{"identity":"value"}'
            with pytest.raises(BridgeIncompatible):
                await client.rotation_submit(enrollment.display_id, "other", {})
            insecure = BridgeClient(session, "http://127.0.0.1:18081", TOKEN)
            with pytest.raises(BridgeIncompatible):
                await insecure.rotation_challenge(enrollment.display_id)
    finally:
        await server.close()


@pytest.mark.parametrize("hass_storage", [{}])
async def test_automatic_overlap_is_saved_before_use_and_survives_reload(hass, tmp_path):
    from homeassistant.config_entries import SOURCE_USER, ConfigEntryState
    from homeassistant.data_entry_flow import FlowResultType
    from homeassistant.util.file import WriteError
    from custom_components.flightwall_display.const import DOMAIN
    from flightwall_bridge.state import DisplayState

    cert, key, ca = _certificates(tmp_path)
    replacement = tmp_path / "replacement"
    replacement.mkdir()
    next_cert, next_key, next_ca = _certificates(replacement)
    old, new = ca.read_text(), next_ca.read_text()
    roots = sorted(hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
                   for pem in (old, new))
    old_fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(old)).hexdigest()
    leaf = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    tls = {"leaf_expires_at": 1900000000, "ca_expires_at": 1900000000,
           "reload_ok": True, "trusted_ca_sha256": roots,
           "active_ca_sha256": old_fingerprint, "leaf_sha256": leaf}
    offered = [new]  # Never accept a replacement that removes the current CA.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    next_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    next_context.load_cert_chain(next_cert, next_key)
    active_context = [context]
    context.set_servername_callback(lambda sock, _name, _initial: setattr(sock, "context", active_context[0]))
    enrollment = Enrollment(str(uuid4()), "TLS HA rotation", "127.0.0.1", TOKEN)
    state = DisplayState()
    restart_on_offer = [False]

    def offer_bundle():
        if restart_on_offer[0]:
            state.epoch = str(uuid4())
            restart_on_offer[0] = False
        return offered[0]

    control, _ = make_apps(enrollment, state, tls_status=lambda: tls,
                           tls_rotation_bundle=offer_bundle)
    server = TestServer(control)
    await server.start_server(ssl=context)
    try:
        flow = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
        result = await hass.config_entries.flow.async_configure(flow["flow_id"], {
            "endpoint": str(server.make_url("/")), "token": TOKEN, "ca_certificate": old,
        })
        assert result["type"] == FlowResultType.CREATE_ENTRY
        await hass.async_block_till_done()
        entry = result["result"]
        assert entry.state == ConfigEntryState.LOADED
        assert entry.runtime_data.trusted_ca_sha256 == [old_fingerprint]
        offered[0] = old + new
        restart_on_offer[0] = True
        await entry.runtime_data.async_refresh()
        assert entry.runtime_data.trusted_ca_sha256 == [old_fingerprint]
        with patch.object(entry.runtime_data._rotation_store, "async_save", side_effect=OSError):
            await entry.runtime_data.async_refresh()
        assert entry.runtime_data.trusted_ca_sha256 == [old_fingerprint]
        # HA's Store can report a write failure only in its logs. A save that
        # returns without persisting must not advance runtime trust either.
        with patch.object(entry.runtime_data._rotation_store, "async_save", return_value=None):
            await entry.runtime_data.async_refresh()
        assert entry.runtime_data.trusted_ca_sha256 == [old_fingerprint]
        cached = {}

        async def cache_without_writing(record):
            cached.update(record)

        # A cached readback must not conceal a failed durable write.
        with patch.object(entry.runtime_data._rotation_store, "async_save", side_effect=cache_without_writing), \
             patch.object(entry.runtime_data._rotation_store, "async_load", side_effect=lambda: cached):
            await entry.runtime_data.async_refresh()
        assert cached and entry.runtime_data.trusted_ca_sha256 == [old_fingerprint]
        with patch.object(entry.runtime_data._rotation_store, "_async_write_data",
                          side_effect=WriteError("simulated storage failure")):
            await entry.runtime_data.async_refresh()
        assert entry.runtime_data.trusted_ca_sha256 == [old_fingerprint]
        await entry.runtime_data.async_refresh()
        assert entry.runtime_data.trusted_ca_sha256 == roots
        assert entry.data["ca_certificate"] == old
        assert await hass.config_entries.async_reload(entry.entry_id)
        await hass.async_block_till_done()
        assert entry.state == ConfigEntryState.LOADED
        assert entry.runtime_data.trusted_ca_sha256 == roots
        # A failed candidate can be replaced without removing the original CA.
        retry_dir = tmp_path / "retry"
        retry_dir.mkdir()
        _, _, retry_ca = _certificates(retry_dir)
        retry = retry_ca.read_text()
        retry_roots = sorted(hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
                             for pem in (old, retry))
        offered[0] = old + retry
        tls["trusted_ca_sha256"] = retry_roots
        tls["leaf_sha256"] = "0" * 64
        await entry.runtime_data.async_refresh()
        assert entry.runtime_data.trusted_ca_sha256 == roots
        tls["leaf_sha256"] = leaf
        restart_on_offer[0] = True
        await entry.runtime_data.async_refresh()
        assert entry.runtime_data.trusted_ca_sha256 == roots
        await entry.runtime_data.async_refresh()
        assert entry.runtime_data.trusted_ca_sha256 == retry_roots
        assert await hass.config_entries.async_reload(entry.entry_id)
        await hass.async_block_till_done()
        assert entry.runtime_data.trusted_ca_sha256 == retry_roots
        # Persisted trust from a different enrollment must not follow this one.
        await entry.runtime_data._rotation_store.async_save({
            "endpoint": "https://127.0.0.2:18081", "display_id": enrollment.display_id,
            "base_ca": old_fingerprint, "ca_certificate": old + new,
        })
        offered[0] = None
        assert await hass.config_entries.async_reload(entry.entry_id)
        await hass.async_block_till_done()
        assert entry.state == ConfigEntryState.LOADED
        assert entry.runtime_data.trusted_ca_sha256 == [old_fingerprint]
        # Re-adopt an overlap, then prove the new CA alone before retiring it.
        tls.update(trusted_ca_sha256=roots, active_ca_sha256=old_fingerprint, leaf_sha256=leaf)
        offered[0] = old + new
        await entry.runtime_data.async_refresh()
        assert entry.runtime_data.trusted_ca_sha256 == roots
        new_fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(new)).hexdigest()
        tls.update(trusted_ca_sha256=[new_fingerprint], active_ca_sha256=new_fingerprint,
                   leaf_sha256=hashlib.sha256(ssl.PEM_cert_to_DER_cert(next_cert.read_text())).hexdigest())
        # A status claim alone cannot retire the CA while the old leaf is active.
        loop = asyncio.get_running_loop()
        original_handler = loop.get_exception_handler()
        expected_resets = []

        def expected_tls_rejection(current_loop, details):
            if (details.get("message") == "Error on transport creation for incoming connection" and
                    isinstance(details.get("exception"), ConnectionResetError)):
                expected_resets.append(details["exception"])
            elif original_handler is not None:
                original_handler(current_loop, details)
            else:
                current_loop.default_exception_handler(details)

        loop.set_exception_handler(expected_tls_rejection)
        try:
            await entry.runtime_data.async_refresh()
            await asyncio.sleep(0.05)
        finally:
            loop.set_exception_handler(original_handler)
        assert entry.runtime_data.trusted_ca_sha256 == roots
        assert entry.data["ca_certificate"] == old
        active_context[0] = next_context
        await entry.runtime_data.async_refresh()
        await hass.async_block_till_done()
        assert entry.runtime_data.trusted_ca_sha256 == [new_fingerprint]
        assert hashlib.sha256(ssl.PEM_cert_to_DER_cert(entry.data["ca_certificate"])).hexdigest() == new_fingerprint
        assert await hass.config_entries.async_reload(entry.entry_id)
        await hass.async_block_till_done()
        assert entry.runtime_data.trusted_ca_sha256 == [new_fingerprint]
    finally:
        await server.close()


def test_ca_validation(tmp_path):
    leaf, key, ca = _certificates(tmp_path)
    pem = ca.read_text()
    for bad in ("not a PEM", pem + pem, pem + key.read_text(), leaf.read_text(), "a" * 8193):
        with pytest.raises(ValueError):
            bridge_tls_context("https://127.0.0.1:18081", bad)
    with pytest.raises(ValueError):
        bridge_tls_context("http://127.0.0.1:18081", pem)
    assert bridge_tls_context("https://127.0.0.1:18081", "") is None


async def test_two_explicit_ca_roots_trust_only_their_own_servers(tmp_path):
    certs = []
    for name in ("old", "new", "untrusted"):
        directory = tmp_path / name
        directory.mkdir()
        certs.append(_certificates(directory))
    old_pem = certs[0][2].read_text()
    new_pem = certs[1][2].read_text()
    third_pem = certs[2][2].read_text()
    client_context = bridge_tls_context("https://127.0.0.1:18081", old_pem + new_pem)
    assert client_context.check_hostname
    assert client_context.verify_mode == ssl.CERT_REQUIRED
    assert len(client_context.get_ca_certs()) == 2
    for invalid in (old_pem * 2, old_pem + new_pem + third_pem,
                    old_pem + "garbage" + new_pem,
                    old_pem + certs[1][0].read_text()):
        with pytest.raises(ValueError):
            bridge_tls_context("https://127.0.0.1:18081", invalid)

    for index, (cert, key, _) in enumerate(certs):
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(cert, key)
        enrollment = Enrollment(str(uuid4()), "TLS lab", "127.0.0.1", TOKEN)
        control, _ = make_apps(enrollment)
        server = TestServer(control)
        await server.start_server(ssl=server_context)
        try:
            endpoint = str(server.make_url("/"))
            async with aiohttp.ClientSession() as session:
                client = BridgeClient(session, endpoint, TOKEN, client_context)
                if index < 2:
                    assert (await client.discover())["id"] == enrollment.display_id
                else:
                    loop = asyncio.get_running_loop()
                    original_handler = loop.get_exception_handler()
                    resets = []

                    def expected_reset(current_loop, ctx):
                        if (ctx.get("message") == "Error on transport creation for incoming connection"
                                and isinstance(ctx.get("exception"), ConnectionResetError)):
                            resets.append(ctx["exception"])
                        elif original_handler is not None:
                            original_handler(current_loop, ctx)
                        else:
                            current_loop.default_exception_handler(ctx)

                    loop.set_exception_handler(expected_reset)
                    try:
                        with pytest.raises(BridgeUnavailable):
                            await client.discover()
                        await asyncio.sleep(0.05)
                    finally:
                        loop.set_exception_handler(original_handler)
        finally:
            await server.close()


async def test_real_ha_https_config_flow(hass, tmp_path):
    from homeassistant.config_entries import SOURCE_USER, ConfigEntryState
    from homeassistant.data_entry_flow import FlowResultType
    from homeassistant.helpers import device_registry as dr
    from homeassistant.helpers import entity_registry as er
    from custom_components.flightwall_display.const import DOMAIN
    from flightwall_bridge.state import DisplayState
    import msgpack

    cert, key, ca = _certificates(tmp_path)
    new_dir = tmp_path / 'new-ca'
    new_dir.mkdir()
    next_cert, next_key, next_ca = _certificates(new_dir)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    replacement_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    replacement_context.load_cert_chain(next_cert, next_key)
    active_context = [context]
    context.set_servername_callback(lambda sock, _name, _initial: setattr(sock, "context", active_context[0]))
    enrollment = Enrollment(str(uuid4()), "TLS HA lab", "127.0.0.1", TOKEN)
    state = DisplayState()
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(ca.read_text())).hexdigest()
    leaf_fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
    tls = {"leaf_expires_at": 1900000000, "ca_expires_at": 1900000000,
           "reload_ok": True, "trusted_ca_sha256": [fingerprint],
           "active_ca_sha256": fingerprint, "leaf_sha256": leaf_fingerprint}
    control, data = make_apps(enrollment, state, tls_status=lambda: tls)
    server = TestServer(control)
    await server.start_server(ssl=context)
    try:
        result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
        inputs = {"endpoint": str(server.make_url("/")), "token": TOKEN, "ca_certificate": "bad"}
        invalid = await hass.config_entries.flow.async_configure(result["flow_id"], inputs)
        assert invalid["errors"] == {"base": "invalid_connection"}
        inputs["ca_certificate"] = ca.read_text() + next_ca.read_text()
        result = await hass.config_entries.flow.async_configure(result["flow_id"], inputs)
        assert result["type"] == FlowResultType.CREATE_ENTRY
        await hass.async_block_till_done()
        entry = result["result"]
        assert entry.state == ConfigEntryState.LOADED
        assert entry.data["ca_certificate"] == inputs["ca_certificate"]
        registry = er.async_get(hass)
        health_id = registry.async_get_entity_id("sensor", DOMAIN, f"{enrollment.display_id}_tls_health")
        next_fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(next_ca.read_text())).hexdigest()
        assert hass.states.get(health_id).attributes["ha_trusted_ca_sha256"] == sorted([fingerprint, next_fingerprint])
        assert hass.states.get(health_id).attributes["bridge_trusted_ca_sha256"] == [fingerprint]
        assert hass.states.get(health_id).attributes["bridge_active_ca_sha256"] == fingerprint
        assert hass.states.get(health_id).attributes["ha_bridge_ca_trust_aligned"] is False
        assert hass.states.get(health_id).attributes["ha_verified_bridge_leaf_sha256"] is None
        tls["trusted_ca_sha256"] = sorted([fingerprint, next_fingerprint])
        await entry.runtime_data.async_refresh()
        await hass.async_block_till_done()
        assert hass.states.get(health_id).attributes["ha_bridge_ca_trust_aligned"] is True
        assert hass.states.get(health_id).attributes["ha_verified_bridge_leaf_sha256"] == leaf_fingerprint
        assert hass.states.get(health_id).attributes["ha_verified_active_ca_sha256"] == fingerprint
        third_dir = tmp_path / "third-ca"
        third_dir.mkdir()
        _, _, third_ca = _certificates(third_dir)
        third_fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(third_ca.read_text())).hexdigest()
        tls["trusted_ca_sha256"] = sorted([fingerprint, third_fingerprint])
        with patch.object(entry.runtime_data.client, "rotation_offer") as offer:
            await entry.runtime_data.async_refresh()
        offer.assert_not_called()  # An explicitly configured second CA is never replaced.
        assert entry.runtime_data.trusted_ca_sha256 == sorted([fingerprint, next_fingerprint])
        tls["trusted_ca_sha256"] = sorted([fingerprint, next_fingerprint])
        tls["active_ca_sha256"] = next_fingerprint
        with patch.object(entry.runtime_data.client, "verified_peer_leaf_sha256", return_value=None) as probe:
            await entry.runtime_data.async_refresh()
        await hass.async_block_till_done()
        assert [hashlib.sha256(cert).hexdigest() for cert in
                probe.call_args.args[0].get_ca_certs(binary_form=True)] == [next_fingerprint]
        assert hass.states.get(health_id).attributes["ha_verified_active_ca_sha256"] is None
        tls["active_ca_sha256"] = fingerprint
        # An existing HTTP connection can still use the old certificate; the
        # evidence must come from a fresh handshake with the replacement CA.
        active_context[0] = replacement_context
        tls["active_ca_sha256"] = next_fingerprint
        tls["leaf_sha256"] = hashlib.sha256(ssl.PEM_cert_to_DER_cert(next_cert.read_text())).hexdigest()
        await entry.runtime_data.async_refresh()
        await hass.async_block_till_done()
        assert hass.states.get(health_id).attributes["ha_verified_active_ca_sha256"] == next_fingerprint
        assert hass.states.get(health_id).attributes["ha_verified_bridge_leaf_sha256"] == tls["leaf_sha256"]
        original_status = entry.runtime_data.client.status
        status_reads = []

        async def restarted_during_probe(display_id):
            result = await original_status(display_id)
            status_reads.append(True)
            return {**result, "epoch": str(uuid4())} if len(status_reads) == 2 else result

        with patch.object(entry.runtime_data.client, "status", side_effect=restarted_during_probe):
            await entry.runtime_data.async_refresh()
        await hass.async_block_till_done()
        assert len(status_reads) == 2
        assert hass.states.get(health_id).attributes["ha_verified_active_ca_sha256"] is None
        assert hass.states.get(health_id).attributes["ha_verified_bridge_leaf_sha256"] is None
        active_context[0] = context
        tls["active_ca_sha256"] = fingerprint
        tls["leaf_sha256"] = "0" * 64
        await entry.runtime_data.async_refresh()
        await hass.async_block_till_done()
        assert hass.states.get(health_id).attributes["ha_verified_bridge_leaf_sha256"] is None
        tls["leaf_sha256"] = leaf_fingerprint
        tls["reload_ok"] = False
        await entry.runtime_data.async_refresh()
        await hass.async_block_till_done()
        assert hass.states.get(health_id).attributes["ha_bridge_ca_trust_aligned"] is None
        assert hass.states.get(health_id).attributes["ha_verified_bridge_leaf_sha256"] is None
        tls["reload_ok"] = True
        devices = dr.async_entries_for_config_entry(dr.async_get(hass), entry.entry_id)
        assert len(devices) == 1
        await hass.services.async_call(DOMAIN, "show_message", {
            "device_id": devices[0].id, "line1": "HTTPS FROM HA", "duration": 60
        }, blocking=True)
        async with TestServer(data) as device, aiohttp.ClientSession() as session:
            async with session.post(device.make_url("/v2/flights")) as response:
                assert response.status == 200
                assert msgpack.unpackb(await response.read(), raw=False)["f"][0]["orig"] == "HTTPS FROM HA"
        assert await hass.config_entries.async_unload(entry.entry_id)
    finally:
        await server.close()

@pytest.mark.parametrize("tls", [
    None, {"reload_ok": 1, "leaf_expires_at": 1800000000, "ca_expires_at": 1900000000},
    {"reload_ok": True, "leaf_expires_at": True, "ca_expires_at": 1900000000},
    {"reload_ok": True, "leaf_expires_at": 1800000000},
    {"reload_ok": True, "leaf_expires_at": -1, "ca_expires_at": 1900000000},
])
async def test_reject_malformed_tls_diagnostics(tls):
    enrollment = Enrollment(str(uuid4()), "TLS lab", "127.0.0.1", TOKEN)
    control, _ = make_apps(enrollment, tls_status=lambda: tls)
    async with TestServer(control) as server, aiohttp.ClientSession() as session:
        client = BridgeClient(session, str(server.make_url("/")), TOKEN)
        with pytest.raises(BridgeIncompatible):
            await client.status(enrollment.display_id)


@pytest.mark.parametrize("fingerprints", [None, [], ["abc"], ["a" * 64] * 2,
                                          ["a" * 64, "b" * 64, "c" * 64],
                                          ["b" * 64, "a" * 64], ["A" * 64], [True]])
async def test_reject_malformed_ca_fingerprints(fingerprints):
    enrollment = Enrollment(str(uuid4()), "TLS lab", "127.0.0.1", TOKEN)
    tls = {"reload_ok": True, "leaf_expires_at": 1800000000,
           "ca_expires_at": 1900000000, "trusted_ca_sha256": fingerprints}
    control, _ = make_apps(enrollment, tls_status=lambda: tls)
    async with TestServer(control) as server, aiohttp.ClientSession() as session:
        with pytest.raises(BridgeIncompatible):
            await BridgeClient(session, str(server.make_url("/")), TOKEN).status(enrollment.display_id)


@pytest.mark.parametrize("active", [None, "abc", "b" * 64, "A" * 64, True])
async def test_reject_active_ca_outside_trust_bundle(active):
    enrollment = Enrollment(str(uuid4()), "TLS lab", "127.0.0.1", TOKEN)
    tls = {"reload_ok": True, "leaf_expires_at": 1800000000,
           "ca_expires_at": 1900000000, "trusted_ca_sha256": ["a" * 64],
           "active_ca_sha256": active}
    control, _ = make_apps(enrollment, tls_status=lambda: tls)
    async with TestServer(control) as server, aiohttp.ClientSession() as session:
        with pytest.raises(BridgeIncompatible):
            await BridgeClient(session, str(server.make_url("/")), TOKEN).status(enrollment.display_id)


@pytest.mark.parametrize("leaf", [None, "abc", "A" * 64, True, ["a" * 64]])
async def test_reject_malformed_leaf_fingerprint(leaf):
    enrollment = Enrollment(str(uuid4()), "TLS lab", "127.0.0.1", TOKEN)
    tls = {"reload_ok": True, "leaf_expires_at": 1800000000,
           "ca_expires_at": 1900000000, "leaf_sha256": leaf}
    control, _ = make_apps(enrollment, tls_status=lambda: tls)
    async with TestServer(control) as server, aiohttp.ClientSession() as session:
        with pytest.raises(BridgeIncompatible):
            await BridgeClient(session, str(server.make_url("/")), TOKEN).status(enrollment.display_id)


@pytest.mark.parametrize("pending", [None, "true", 1, [], {}])
async def test_reject_malformed_pending_delivery(pending):
    from flightwall_bridge.state import DisplayState

    class BadState(DisplayState):
        def status(self):
            return {**super().status(), "delivery_pending": pending}

    enrollment = Enrollment(str(uuid4()), "Lab", "127.0.0.1", TOKEN)
    control, _ = make_apps(enrollment, BadState())
    async with TestServer(control) as server, aiohttp.ClientSession() as session:
        client = BridgeClient(session, str(server.make_url("/")), TOKEN)
        with pytest.raises(BridgeIncompatible):
            await client.status(enrollment.display_id)


async def test_legacy_status_without_pending_delivery_is_accepted():
    from flightwall_bridge.state import DisplayState

    class LegacyState(DisplayState):
        def status(self):
            result = super().status()
            result.pop("delivery_pending")
            result.pop("routing_remaining_seconds")
            return result

    enrollment = Enrollment(str(uuid4()), "Lab", "127.0.0.1", TOKEN)
    control, _ = make_apps(enrollment, LegacyState())
    async with TestServer(control) as server, aiohttp.ClientSession() as session:
        client = BridgeClient(session, str(server.make_url("/")), TOKEN)
        assert "delivery_pending" not in await client.status(enrollment.display_id)
