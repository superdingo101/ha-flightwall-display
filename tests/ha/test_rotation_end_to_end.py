"""Exercise automatic CA handoff through real HA, HTTPS and private volumes."""
from __future__ import annotations

from contextlib import ExitStack
import asyncio
import hashlib
import json
import os
from pathlib import Path
import ssl
import sys
from unittest.mock import patch
from uuid import uuid4

from aiohttp.test_utils import TestServer
from aiohttp import web
from homeassistant.config_entries import SOURCE_USER
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import entity_registry as er
import pytest
import pytest_socket

from flightwall_bridge.rotation_exchange import RotationExchange
from flightwall_bridge.server import Enrollment, make_apps
from flightwall_bridge.state import DisplayState
from custom_components.flightwall_display.rotation_identity import RotationIdentity


@pytest.fixture(autouse=True)
def local_sockets_only():
    pytest_socket.enable_socket()
    pytest_socket.socket_allow_hosts(['127.0.0.1'], allow_unix_socket=True)


@pytest.fixture
def hass_storage():
    """Use actual durable storage for the HA identity and CA overlap."""
    return {}


@pytest.mark.parametrize('real_controller', [False, True], ids=['synthetic-controller', 'https-controller'])
async def test_automatic_rotation_from_existing_enrollment_through_retirement(hass, tmp_path, monkeypatch, real_controller):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / 'deploy'))
    import compose_pki as pki
    import certificates as certs
    import stage
    import flightwall_trust
    from routing import attestation

    paths = [tmp_path / name for name in ('pki', 'bridge', 'routing', 'state')]
    pki_dir, bridge, routing, state_dir = paths
    for path in paths:
        path.mkdir(mode=0o700)
    mailbox = tmp_path / 'exchange'
    mailbox.mkdir(mode=0o700)
    network = {'interface': 'test0', 'device': '10.99.0.42', 'listener': '10.99.0.1',
               'control': '127.0.0.1', 'device_port': 18080, 'control_port': 18081}
    uid = os.getuid()
    private_ip = stage.private_ip
    with ExitStack() as stack:
        for obj, name in ((pki, 'ROOT_UID'), (stage, 'BRIDGE_UID'), (certs, 'ROOT_UID'),
                          (certs, 'BRIDGE_UID'), (attestation, 'ROOT_UID')):
            stack.enter_context(patch.object(obj, name, uid))
        stack.enter_context(patch.object(stage, 'private_ip', side_effect=lambda ip:
                                         ip if ip == '127.0.0.1' else private_ip(ip)))

        def setup():
            pki.reconcile(*paths, network, 'Synthetic display')
            pki.initialize_rotation_exchange(mailbox)
            stage.write(state_dir / 'owner-id', b'a' * 32, 0o600)
            return stage.strict_json((pki_dir / 'installation/identity.json').read_bytes())

        installation = await hass.async_add_executor_job(setup)
        exchange = RotationExchange(mailbox, bridge / 'rotation-challenge.json', root_uid=uid)
        enrollment = Enrollment(installation['display_id'], 'Synthetic display', '127.0.0.1', installation['token'])
        state = DisplayState()
        old_ca = (bridge / 'ca.pem').read_text()
        old_hash = hashlib.sha256(ssl.PEM_cert_to_DER_cert(old_ca)).hexdigest()
        leaf = (bridge / 'tls/cert.pem').read_text()
        tls = {'reload_ok': True, 'trusted_ca_sha256': [old_hash], 'active_ca_sha256': old_hash,
               'leaf_sha256': hashlib.sha256(ssl.PEM_cert_to_DER_cert(leaf)).hexdigest(),
               'leaf_expires_at': 1900000000, 'ca_expires_at': 1900000000}
        offered = [None]

        def server_context():
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(bridge / 'tls/cert.pem', bridge / 'tls/key.pem')
            return context

        original_context = await hass.async_add_executor_job(server_context)
        active = [original_context]
        original_context.set_servername_callback(lambda sock, _name, _initial: setattr(sock, 'context', active[0]))
        control, _ = make_apps(enrollment, state, tls_status=lambda: tls,
                               tls_rotation_bundle=lambda: offered[0], rotation_exchange=exchange)
        responses = []

        @web.middleware
        async def observe_response(request, handler):
            response = await handler(request)
            responses.append(response.status)
            return response

        control.middlewares.insert(0, observe_response)
        server = TestServer(control)
        await server.start_server(ssl=original_context)
        boot, clock = str(uuid4()), [10_000_000_000]

        def tick():
            with pki.locked(pki_dir):
                return pki.rotation_tick(*paths, mailbox, network, boot_id=boot, now=clock[0])

        def setup_rotation():
            with pki.locked(pki_dir):
                pki.prepare_rotation(pki_dir, bridge, routing, network)
                pki.install_rotation_overlap(pki_dir, bridge, routing, network)
            bundle = (bridge / 'ca.pem').read_text()
            certs_pem, context = flightwall_trust.contexts(bundle.encode())
            roots = sorted(hashlib.sha256(ssl.PEM_cert_to_DER_cert(item)).hexdigest() for item in certs_pem)
            return bundle, roots

        def controller_receipt():
            leaf_der = stage.openssl('x509', '-in', bridge / 'tls/cert.pem', '-outform', 'DER')
            context = flightwall_trust.combined_context((routing / 'ca.pem').read_bytes())
            reporter = attestation.RotationAttestor(state_dir, enrollment.display_id, boot_id=boot,
                                                    clock=lambda: clock[0])
            reporter.observe({'id': enrollment.display_id, 'epoch': state.epoch, 'tls': tls}, context, leaf_der)

        async def issue_controller_receipt(*, invalid_token=False):
            if not real_controller:
                await hass.async_add_executor_job(controller_receipt)
                return
            # StatusClient owns SIGALRM and must run in its own main thread.
            # Keep the real HA event loop alive while the separate controller
            # opens a fresh authenticated TLS connection to the actual bridge.
            code = '''
import json, os, sys
from types import SimpleNamespace
import flightwall_trust
from routing import attestation, lease
data = json.load(sys.stdin)
flightwall_trust.ROOT_UID = os.getuid()
attestation.ROOT_UID = os.getuid()
config = SimpleNamespace(control="127.0.0.1", control_port=data["port"],
    ca_file=data["ca"], token=data["token"], display_id=data["display_id"])
proof = attestation.RotationAttestor(data["state"], data["display_id"],
    boot_id=data["boot"], clock=lambda: data["clock"])
lease.StatusClient(config, attestor=proof).read()
'''
            child = await asyncio.create_subprocess_exec(
                sys.executable, '-c', code,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            params = {'port': server.make_url('/').port, 'ca': str(routing / 'ca.pem'),
                      'token': ('x' * 43 if invalid_token else installation['token']),
                      'display_id': enrollment.display_id, 'state': str(state_dir),
                      'boot': boot, 'clock': clock[0]}
            try:
                _, errors = await asyncio.wait_for(child.communicate(json.dumps(params).encode()), timeout=15)
            finally:
                if child.returncode is None:
                    try:
                        child.kill()
                    except ProcessLookupError:
                        pass
                    await asyncio.shield(child.wait())
            assert child.returncode == 0, errors.decode(errors='replace')

        try:
            result = await hass.config_entries.flow.async_init('flightwall_display', context={'source': SOURCE_USER})
            result = await hass.config_entries.flow.async_configure(result['flow_id'], {
                'endpoint': str(server.make_url('/')), 'token': installation['token'], 'ca_certificate': old_ca})
            assert result['type'] == FlowResultType.CREATE_ENTRY
            await hass.async_block_till_done()
            entry = result['result']
            await entry.runtime_data.async_refresh()
            await entry.runtime_data.client.show(enrollment.display_id, 'ROTATION TEST', '', 300)
            before = state.status()
            assert (mailbox / 'registration.json').is_file()
            assert await hass.async_add_executor_job(tick) == 'idle'
            assert (pki_dir / 'installation/ha-identity.pub').is_file()
            coordinator = entry.runtime_data
            original_identity = coordinator._rotation_identity
            coordinator._rotation_identity = RotationIdentity(hass, uuid4().hex, enrollment.display_id)
            await coordinator.async_refresh()
            await hass.async_block_till_done()
            assert coordinator.data['ha_rotation_identity'] == 'mismatch'
            health_id = er.async_get(hass).async_get_entity_id(
                'sensor', 'flightwall_display', f'{enrollment.display_id}_tls_health')
            assert hass.states.get(health_id).attributes['ha_rotation_identity'] == 'mismatch'
            coordinator._rotation_identity = original_identity
            await coordinator.async_refresh()
            assert coordinator.data['ha_rotation_identity'] == 'registered'
            bundle, roots = await hass.async_add_executor_job(setup_rotation)
            offered[0] = bundle
            tls['trusted_ca_sha256'] = roots
            await entry.runtime_data.async_refresh()
            assert entry.runtime_data.trusted_ca_sha256 == roots
            assert await hass.async_add_executor_job(tick) == 'awaiting_controller'
            clock[0] += 1
            if real_controller:
                responses.clear()
                await issue_controller_receipt(invalid_token=True)
                assert 401 in responses
                assert not (state_dir / 'rotation-attestation.json').exists()
                assert await hass.async_add_executor_job(tick) == 'awaiting_controller'
            await issue_controller_receipt()
            assert await hass.async_add_executor_job(tick) == 'awaiting_home_assistant'
            # A cached in-memory overlap must not mask lost durable trust.
            saved_trust = Path(entry.runtime_data._rotation_store.path)
            saved_bytes = saved_trust.read_bytes()
            saved_trust.unlink()
            await entry.runtime_data.async_refresh()
            assert entry.runtime_data.data['ha_rotation_identity'] == 'unavailable'
            assert not (mailbox / 'acknowledgment.json').exists()
            saved_trust.write_bytes(saved_bytes)
            saved_trust.chmod(0o600)
            original_sign = entry.runtime_data._rotation_identity.async_sign

            async def sign_then_lose_trust(*args):
                result = await original_sign(*args)
                saved_trust.unlink()
                return result

            with patch.object(entry.runtime_data._rotation_identity, 'async_sign', side_effect=sign_then_lose_trust):
                await entry.runtime_data.async_refresh()
            assert entry.runtime_data.data['ha_rotation_identity'] == 'unavailable'
            assert not (mailbox / 'acknowledgment.json').exists()
            saved_trust.write_bytes(saved_bytes)
            saved_trust.chmod(0o600)
            await entry.runtime_data.async_refresh()
            assert await hass.async_add_executor_job(tick) == 'switched'
            active[0] = await hass.async_add_executor_job(server_context)
            new_ca = (pki_dir / 'rotation-candidate/ca.pem').read_text()
            new_hash = hashlib.sha256(ssl.PEM_cert_to_DER_cert(new_ca)).hexdigest()
            new_leaf = (bridge / 'tls/cert.pem').read_text()
            tls.update(active_ca_sha256=new_hash,
                       leaf_sha256=hashlib.sha256(ssl.PEM_cert_to_DER_cert(new_leaf)).hexdigest())
            clock[0] += 1
            assert await hass.async_add_executor_job(tick) == 'awaiting_controller'
            clock[0] += 1
            await issue_controller_receipt()
            assert await hass.async_add_executor_job(tick) == 'awaiting_home_assistant'
            await entry.runtime_data.async_refresh()
            assert await hass.async_add_executor_job(tick) == 'retired'
            tls['trusted_ca_sha256'] = [new_hash]
            offered[0] = None
            await entry.runtime_data.async_refresh()
            await hass.async_block_till_done()
            assert entry.runtime_data.trusted_ca_sha256 == [new_hash]
            assert await hass.config_entries.async_reload(entry.entry_id)
            await hass.async_block_till_done()
            assert entry.runtime_data.trusted_ca_sha256 == [new_hash]
            after = state.status()
            assert after['epoch'] == before['epoch']
            assert after['revision'] == before['revision']
            assert after['desired_state'] == 'message'
            assert 0 < after['remaining_seconds'] <= before['remaining_seconds']
            assert not (pki_dir / 'rotation-candidate').exists()
        finally:
            await server.close()
