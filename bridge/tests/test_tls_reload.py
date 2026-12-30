"""Real TLS handshakes across atomic leaf generations; no external network."""
from pathlib import Path
import hashlib
import os
import ssl
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'deploy'))
import stage
import certificates
import flightwall_trust
from flightwall_bridge import tls


def handshake(context, trust, ip, maximum=None):
    trust.maximum_version = maximum or ssl.TLSVersion.MAXIMUM_SUPPORTED
    si, so, ci, co = (ssl.MemoryBIO() for _ in range(4))
    server = context.wrap_bio(si, so, server_side=True)
    client = trust.wrap_bio(ci, co, server_hostname=ip)
    pending = [client, server]
    for _ in range(20):
        for peer in pending[:]:
            try:
                peer.do_handshake()
            except ssl.SSLWantReadError:
                pass
            else:
                pending.remove(peer)
        si.write(co.read())
        ci.write(so.read())
        if not pending:
            return client.getpeercert(binary_form=True), (server, client, so, ci)
    raise AssertionError('incomplete handshake')


class HotReloadTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.pki = self.root / 'pki'
        self.pki.mkdir()
        self.active = self.root / 'active'
        self.candidate = self.root / 'candidate'
        self.ip = '192.168.56.10'
        stage.generate_ca(self.pki)
        for directory in (self.active, self.candidate):
            directory.mkdir()
            directory.chmod(0o755)
            stage.generate_leaf(self.pki, directory, self.ip)
        uid = patch.object(tls, 'ROOT_UID', os.getuid())
        uid.start()
        self.addCleanup(uid.stop)
        trust_uid = patch.object(flightwall_trust, 'ROOT_UID', os.getuid())
        trust_uid.start()
        self.addCleanup(trust_uid.stop)
        self.reload = tls.ReloadableTLS(self.active, self.pki / 'ca.pem', self.ip)
        self.trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.trust.load_verify_locations(cafile=str(self.pki / 'ca.pem'))

    def peer(self, path):
        return stage.openssl('x509', '-in', path / 'cert.pem', '-outform', 'DER')

    def test_ip_handshake_new_generation_existing_session_rollback(self):
        old = self.peer(self.active)
        new = self.peer(self.candidate)
        observed, (server, client, so, ci) = handshake(self.reload.listener, self.trust, self.ip)
        self.assertEqual(observed, old)
        certificates.exchange(self.active, self.candidate)
        self.assertEqual(handshake(self.reload.listener, self.trust, self.ip)[0], new)
        self.assertEqual(handshake(self.reload.listener, self.trust, self.ip,
                                   ssl.TLSVersion.TLSv1_2)[0], new)
        self.assertTrue(self.reload.status()['reload_ok'])
        server.write(b'original session still works')
        ci.write(so.read())
        self.assertEqual(client.read(1024), b'original session still works')
        certificates.exchange(self.active, self.candidate)
        self.assertEqual(handshake(self.reload.listener, self.trust, self.ip)[0], old)

    def test_bad_key_and_wrong_ip_retain_original_context(self):
        old = self.peer(self.active)
        (self.candidate / 'key.pem').write_bytes((self.active / 'key.pem').read_bytes())
        certificates.exchange(self.active, self.candidate)
        self.assertEqual(handshake(self.reload.listener, self.trust, self.ip)[0], old)
        self.assertFalse(self.reload.status()['reload_ok'])
        certificates.exchange(self.active, self.candidate)
        self.assertEqual(handshake(self.reload.listener, self.trust, self.ip)[0], old)
        self.assertTrue(self.reload.status()['reload_ok'])
        (self.candidate / 'key.pem').unlink()
        (self.candidate / 'cert.pem').unlink()
        stage.generate_leaf(self.pki, self.candidate, '192.168.56.11')
        certificates.exchange(self.active, self.candidate)
        self.assertEqual(handshake(self.reload.listener, self.trust, self.ip)[0], old)
        self.assertFalse(self.reload.status()['reload_ok'])

    def test_symlink_generation_rejected(self):
        old = self.peer(self.active)
        self.active.rename(self.root / 'retained')
        self.active.symlink_to(self.candidate, target_is_directory=True)
        self.assertEqual(handshake(self.reload.listener, self.trust, self.ip)[0], old)
        self.assertFalse(self.reload.status()['reload_ok'])

    def test_ca_overlap_switch_and_retirement(self):
        self.assertIsNone(self.reload.rotation_bundle())
        next_pki = self.root / 'next-pki'
        next_pki.mkdir()
        stage.generate_ca(next_pki)
        next_leaf = self.root / 'next-leaf'
        next_leaf.mkdir(mode=0o755)
        next_leaf.chmod(0o755)
        stage.generate_leaf(next_pki, next_leaf, self.ip)
        old_ca = (self.pki / 'ca.pem').read_bytes()
        new_ca = (next_pki / 'ca.pem').read_bytes()
        fingerprint = lambda data: hashlib.sha256(ssl.PEM_cert_to_DER_cert(data.decode())).hexdigest()
        ca = self.pki / 'ca.pem'

        def publish(data):
            pending = self.pki / 'ca-pending'
            stage.write(pending, data, 0o444)
            os.replace(pending, ca)

        publish(old_ca + new_ca)
        self.assertEqual(handshake(self.reload.listener, self.trust, self.ip)[0], self.peer(self.active))
        self.assertTrue(self.reload.status()['reload_ok'])
        self.assertEqual(self.reload.status()['trusted_ca_sha256'],
                         sorted([fingerprint(old_ca), fingerprint(new_ca)]))
        self.assertEqual(self.reload.rotation_bundle(), (old_ca + new_ca).decode('ascii'))
        self.assertEqual(self.reload.status()['active_ca_sha256'], fingerprint(old_ca))
        self.assertEqual(self.reload.status()['leaf_sha256'], hashlib.sha256(self.peer(self.active)).hexdigest())
        certificates.exchange(self.active, next_leaf)
        new_trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        new_trust.load_verify_locations(cadata=new_ca.decode())
        self.assertEqual(handshake(self.reload.listener, new_trust, self.ip)[0], self.peer(self.active))
        self.assertTrue(self.reload.status()['reload_ok'])
        self.assertEqual(self.reload.status()['active_ca_sha256'], fingerprint(new_ca))
        self.assertEqual(self.reload.status()['leaf_sha256'], hashlib.sha256(self.peer(self.active)).hexdigest())
        publish(new_ca)
        self.assertEqual(handshake(self.reload.listener, new_trust, self.ip)[0], self.peer(self.active))
        self.assertTrue(self.reload.status()['reload_ok'])
        self.assertEqual(self.reload.status()['trusted_ca_sha256'], [fingerprint(new_ca)])
        self.assertIsNone(self.reload.rotation_bundle())

    def test_invalid_ca_change_keeps_last_valid_context(self):
        old = self.peer(self.active)
        ca = self.pki / 'ca.pem'
        data = ca.read_bytes()
        pending = self.pki / 'ca-pending'
        stage.write(pending, data + data, 0o444)
        os.replace(pending, ca)
        self.assertEqual(handshake(self.reload.listener, self.trust, self.ip)[0], old)
        self.assertFalse(self.reload.status()['reload_ok'])
        stage.write(pending, data, 0o444)
        os.replace(pending, ca)
        self.assertEqual(handshake(self.reload.listener, self.trust, self.ip)[0], old)
        self.assertTrue(self.reload.status()['reload_ok'])


class LiveRenewalTests(unittest.IsolatedAsyncioTestCase):
    async def test_journaled_ca_switch_and_abort_keep_message_state(self):
        import asyncio
        import aiohttp
        import compose_pki as pki
        import json
        from uuid import uuid4
        from aiohttp.test_utils import TestClient, TestServer
        from flightwall_bridge.server import Enrollment, make_apps
        from flightwall_bridge.state import DisplayState

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            paths = [root / name for name in ('pki', 'bridge', 'routing', 'state')]
            for path in paths:
                path.mkdir()
            pki_dir, bridge, routing, state_dir = paths
            ip = '127.0.0.1'
            network = {'interface': 'test0', 'device': '10.99.0.42', 'listener': '10.99.0.1',
                       'control': ip, 'device_port': 18080, 'control_port': 18081}
            with patch.object(stage, 'private_ip', return_value=ip), \
                    patch.object(stage, 'BRIDGE_UID', os.getuid()), \
                    patch.object(pki, 'ROOT_UID', os.getuid()), \
                    patch.object(tls, 'ROOT_UID', os.getuid()), \
                    patch.object(flightwall_trust, 'ROOT_UID', os.getuid()):
                pki.reconcile(*paths, network, 'Synthetic')
                old_ca = (pki_dir / 'installation/ca.pem').read_bytes()
                reload = tls.ReloadableTLS(bridge / 'tls', bridge / 'ca.pem', ip)
                state = DisplayState()
                identity = json.loads((pki_dir / 'installation/identity.json').read_text())
                enrollment = Enrollment(identity['display_id'], 'Synthetic', ip, identity['token'])
                control, data = make_apps(enrollment, state, tls_status=reload.status,
                                          tls_rotation_bundle=reload.rotation_bundle)
                server = TestServer(control, host=ip)
                await server.start_server(ssl=reload.listener)
                old_trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                old_trust.load_verify_locations(cadata=old_ca.decode())
                try:
                    async with TestClient(server) as ctrl, TestClient(TestServer(data, host=ip)) as device:
                        headers = {'Authorization': 'Bearer ' + enrollment.token, 'Connection': 'close'}
                        base = '/v1/displays/' + enrollment.display_id
                        async with ctrl.put(base + '/message', ssl=old_trust, headers=headers, json={
                            'epoch': state.epoch, 'expected_revision': state.revision,
                            'operation_id': str(uuid4()), 'line1': 'CA SWITCH', 'ttl_seconds': 300,
                        }) as response:
                            self.assertEqual(response.status, 200)
                        async with device.post('/v2/flights') as response:
                            self.assertEqual(response.status, 200)
                            body = await response.read()
                        before = state.status()
                        with pki.locked(pki_dir):
                            pki.prepare_rotation(pki_dir, bridge, routing, network)
                            pki.install_rotation_overlap(pki_dir, bridge, routing, network)
                            stage.write(state_dir / 'owner-id', b'a' * 32, 0o600)
                            challenge = pki.issue_rotation_challenge(*paths, network)
                        async with ctrl.get(base + '/rotation/ca', ssl=old_trust, headers=headers) as response:
                            self.assertEqual(response.status, 200)
                            self.assertEqual((await response.json())['ca_certificate'].encode(),
                                             (bridge / 'ca.pem').read_bytes())
                        async with ctrl.get(base + '/rotation/ca', ssl=old_trust) as response:
                            self.assertEqual(response.status, 401)
                        # StatusClient uses SIGALRM and must run in its own
                        # main thread; the live bridge remains on this loop.
                        child_code = '''
import os, sys
from pathlib import Path
import flightwall_trust
from routing import attestation, lease
flightwall_trust.ROOT_UID = os.getuid()
attestation.ROOT_UID = os.getuid()
state, bridge, display, port = sys.argv[1:]
config = lease.Settings('test0', '10.99.0.42', '10.99.0.1', 18080,
                        ('93.184.216.34',), '127.0.0.1', int(port), display,
                        str(Path(bridge) / 'ca.pem'), (Path(bridge) / 'token').read_text().strip())
proof = attestation.RotationAttestor(Path(state), display)
lease.StatusClient(config, attestor=proof).read()
'''
                        process = await asyncio.create_subprocess_exec(
                            sys.executable, '-c', child_code, str(state_dir), str(bridge),
                            enrollment.display_id, str(server.port),
                            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                        _, errors = await process.communicate()
                        self.assertEqual(process.returncode, 0, errors.decode())
                        with pki.locked(pki_dir):
                            self.assertEqual(pki.verify_rotation_controller(*paths, network)['nonce'],
                                             challenge['nonce'])
                            # A real operator must separately inspect HA's
                            # configured trust. This fixture simulates that
                            # confirmation; the controller proof is real.
                            pki.operator_confirmed_rotation_switch(
                                *paths, network,
                                ha_confirmed_ca=pki._certificate_sha256(
                                    pki_dir / 'rotation-candidate/ca.pem'),
                                ha_trust_aligned=True)
                        new_ca = (pki_dir / 'rotation-candidate/ca.pem').read_bytes()
                        new_trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                        new_trust.load_verify_locations(cadata=new_ca.decode())
                        with self.assertRaises(aiohttp.ClientConnectorCertificateError):
                            await ctrl.get(base, ssl=old_trust, headers=headers)
                        async with ctrl.get(base, ssl=new_trust, headers=headers) as response:
                            self.assertEqual(response.status, 200)
                            self.assertTrue((await response.json())['tls']['reload_ok'])
                        with pki.locked(pki_dir):
                            post = pki.issue_rotation_challenge(*paths, network, after_switch=True)
                        process = await asyncio.create_subprocess_exec(
                            sys.executable, '-c', child_code, str(state_dir), str(bridge),
                            enrollment.display_id, str(server.port),
                            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                        _, errors = await process.communicate()
                        self.assertEqual(process.returncode, 0, errors.decode())
                        with pki.locked(pki_dir):
                            self.assertEqual(pki.verify_rotation_controller(
                                *paths, network, after_switch=True)['nonce'], post['nonce'])
                        async with device.post('/v2/flights') as response:
                            self.assertEqual(await response.read(), body)
                        with pki.locked(pki_dir):
                            pki.abort_rotation_leaf_switch(pki_dir, bridge, routing, network)
                        async with ctrl.get(base, ssl=old_trust, headers=headers) as response:
                            self.assertEqual(response.status, 200)
                        after = state.status()
                        self.assertEqual(after['epoch'], before['epoch'])
                        self.assertEqual(after['revision'], before['revision'])
                        self.assertEqual(after['desired_state'], 'message')
                        self.assertLessEqual(after['remaining_seconds'], before['remaining_seconds'])
                        self.assertGreater(after['remaining_seconds'], 0)
                finally:
                    await server.close()

    async def test_authenticated_new_leaf_during_active_message(self):
        import asyncio
        import json
        from uuid import uuid4
        from aiohttp.test_utils import TestClient, TestServer
        from flightwall_bridge.server import Enrollment, make_apps
        from flightwall_bridge.state import DisplayState
        import renewal

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            pki = root / 'pki'
            pki.mkdir()
            active = root / 'active'
            candidate = root / 'candidate'
            ip = '127.0.0.1'
            stage.generate_ca(pki)
            # Only this synthetic certificate fixture uses loopback; the
            # production staging network validator remains unchanged.
            with patch.object(stage, 'private_ip', return_value=ip):
                for directory in (active, candidate):
                    directory.mkdir()
                    directory.chmod(0o755)
                    stage.generate_leaf(pki, directory, ip)
            with patch.object(tls, 'ROOT_UID', os.getuid()), \
                    patch.object(flightwall_trust, 'ROOT_UID', os.getuid()):
                reload = tls.ReloadableTLS(active, pki / 'ca.pem', ip)
                state = DisplayState()
                enrollment = Enrollment(str(uuid4()), 'Synthetic', ip, 'A' * 43)
                control, data = make_apps(enrollment, state, tls_status=reload.status)
                trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                trust.load_verify_locations(cafile=str(pki / 'ca.pem'))
                server = TestServer(control, host=ip)
                await server.start_server(ssl=reload.listener)
                try:
                    async with TestClient(server) as ctrl, TestClient(TestServer(data, host=ip)) as device:
                        headers = {'Authorization': 'Bearer ' + enrollment.token}
                        base = '/v1/displays/' + enrollment.display_id
                        async with ctrl.put(base + '/message', ssl=trust, headers=headers, json={
                            'epoch': state.epoch, 'expected_revision': state.revision,
                            'operation_id': str(uuid4()), 'line1': 'RENEWAL TEST',
                            'ttl_seconds': 300,
                        }) as response:
                            self.assertEqual(response.status, 200)
                        async with device.post('/v2/flights') as response:
                            self.assertEqual(response.status, 200)
                            body = await response.read()
                        before = state.status()
                        snapshot = {'bridge/bridge.json': json.dumps(
                            {'display_id': enrollment.display_id}).encode(),
                            'bridge/token': enrollment.token.encode()}
                        network = {'control': ip, 'control_port': server.port}
                        # Real fresh HTTPS check including CA, IP, leaf pin
                        # and bearer authentication as used by host timer.
                        self.assertEqual(await asyncio.to_thread(
                            renewal.probe, root, network, snapshot,
                            renewal.fingerprint(active / 'cert.pem')), before['epoch'])
                        certificates.exchange(active, candidate)
                        self.assertEqual(await asyncio.to_thread(
                            renewal.probe, root, network, snapshot,
                            renewal.fingerprint(active / 'cert.pem')), before['epoch'])
                        async with device.post('/v2/flights') as response:
                            self.assertEqual(await response.read(), body)
                        after = state.status()
                        self.assertEqual(after['epoch'], before['epoch'])
                        self.assertEqual(after['revision'], before['revision'])
                        self.assertEqual(after['last_served_revision'], before['last_served_revision'])
                        self.assertEqual(after['desired_state'], 'message')
                        self.assertLessEqual(after['remaining_seconds'], before['remaining_seconds'])
                        self.assertGreater(after['remaining_seconds'], before['remaining_seconds'] - 10)

                        # Change the issuing root while the same HA message is
                        # active. Fresh TLS connections must use the new leaf
                        # without recreating the bridge or its state.
                        next_pki, next_leaf = root / 'next-pki', root / 'next-leaf'
                        next_pki.mkdir(mode=0o700)
                        next_leaf.mkdir(mode=0o755)
                        next_leaf.chmod(0o755)
                        stage.generate_ca(next_pki)
                        with patch.object(stage, 'private_ip', return_value=ip):
                            stage.generate_leaf(next_pki, next_leaf, ip)
                        ca_file = pki / 'ca.pem'
                        old_ca, new_ca = ca_file.read_bytes(), (next_pki / 'ca.pem').read_bytes()
                        pending = pki / 'ca-next'

                        def publish_ca(data):
                            stage.write(pending, data, 0o444)
                            os.replace(pending, ca_file)

                        publish_ca(old_ca + new_ca)
                        overlap = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                        overlap.load_verify_locations(cadata=(old_ca + new_ca).decode())
                        new_only = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                        new_only.load_verify_locations(cadata=new_ca.decode())
                        close_headers = {**headers, 'Connection': 'close'}
                        async with ctrl.get(base, ssl=overlap, headers=close_headers) as response:
                            self.assertEqual(response.status, 200)
                        certificates.exchange(active, next_leaf)
                        async with ctrl.get(base, ssl=overlap, headers=close_headers) as response:
                            self.assertEqual(response.status, 200)
                        publish_ca(new_ca)
                        async with ctrl.get(base, ssl=new_only, headers=close_headers) as response:
                            self.assertEqual(response.status, 200)
                            self.assertTrue((await response.json())['tls']['reload_ok'])
                        async with device.post('/v2/flights') as response:
                            self.assertEqual(await response.read(), body)
                        rotated = state.status()
                        self.assertEqual(rotated['epoch'], before['epoch'])
                        self.assertEqual(rotated['revision'], before['revision'])
                        self.assertEqual(rotated['desired_state'], 'message')
                        self.assertLessEqual(rotated['remaining_seconds'], before['remaining_seconds'])
                        self.assertGreater(rotated['remaining_seconds'], 0)
                finally:
                    await server.close()

