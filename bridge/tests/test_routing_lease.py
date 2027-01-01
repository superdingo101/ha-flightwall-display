"""Mock the privileged backend; only the separate CI namespace test runs nft."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch
from uuid import uuid4

from routing.lease import Settings, lease_for, NftLease, run, LEASE_SECONDS


class SettingsTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / 'config.json'
        token = self.path.with_name('token')
        token.write_text('a' * 43)
        token.chmod(0o600)
        self.config = dict(interface='wlan0', device='10.42.0.100', listener='10.42.0.1',
                           device_port=18080, destinations=['93.184.216.34'], control='192.168.0.231',
                           control_port=18081, display_id=str(uuid4()), ca_file='/tmp/ca.pem', token_file=str(token))

    def load(self, **changes):
        self.path.write_text(json.dumps({**self.config, **changes}))
        self.path.chmod(0o600)
        return Settings.load(self.path)

    def test_valid_and_token_not_repr(self):
        settings = self.load()
        self.assertEqual(settings.destinations, ('93.184.216.34',))
        self.assertNotIn('a' * 43, repr(settings))

    def test_scope_and_injection_rejected(self):
        for changes in (dict(interface='lo'), dict(interface='x";delete'), dict(device='0.0.0.0'),
                        dict(device=self.config['listener']), dict(destinations=[]),
                        dict(destinations=['192.168.1.1']), dict(destinations=['224.0.0.1']),
                        dict(destinations=['93.184.216.34'] * 2), dict(destinations=['0.0.0.0/0']),
                        dict(device_port=80), dict(control_port=True), dict(control='8.8.8.8'),
                        dict(ca_file='relative.pem'), dict(extra=True), dict(device_mac='02:00:00:00:00:01')):
            with self.subTest(changes=changes), self.assertRaises((ValueError, TypeError)):
                self.load(**changes)

    def test_private_config_and_token(self):
        self.load()
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            Settings.load(self.path)
        Path(self.config['token_file']).chmod(0o644)
        with self.assertRaises(ValueError):
            self.load()

    def test_nft_batches_are_scoped_and_atomic(self):
        apply = Mock()
        route = NftLease(self.load(), apply=apply)
        route.start()
        init = apply.call_args.args[0]
        self.assertIn('flags timeout', init)
        self.assertIn('iifname "wlan0" ip saddr 10.42.0.100 ip daddr @active_targets tcp dport 80 dnat to 10.42.0.1:18080', init)
        self.assertNotIn('93.184.216.34', init)  # idle: no targets in set
        route.renew(5000)
        self.assertEqual(apply.call_args.args[0], f'flush set ip {route.table} active_targets\nadd element ip {route.table} active_targets {{ 93.184.216.34 timeout 5000ms }}\n')
        route.renew(0)
        self.assertEqual(apply.call_args.args[0], f'flush set ip {route.table} active_targets\n')
        for bad in (-1, 5001, True, '10'):
            with self.assertRaises(ValueError):
                route.renew(bad)
        route.close()
        self.assertEqual(apply.call_args.args[0], f'delete table ip {route.table}\n')
        route.close()
        self.assertEqual(apply.call_count, 4)

    def test_failed_create_does_not_delete_existing_table(self):
        apply = Mock(side_effect=OSError())
        route = NftLease(self.load(), apply=apply)
        with self.assertRaises(OSError):
            route.start()
        route.close()
        self.assertEqual(apply.call_count, 1)


class DecisionTests(unittest.TestCase):
    def test_decisions(self):
        id = str(uuid4())
        status = dict(id=id, desired_state='message', remaining_seconds=30)
        self.assertEqual(lease_for({**status, 'remaining_seconds': 0, 'routing_remaining_seconds': 30}, id, 0), 5000)
        self.assertEqual(lease_for(status, id, 0), LEASE_SECONDS * 1000)
        self.assertEqual(lease_for({**status, 'remaining_seconds': 1.5}, id, .5), 1000)
        for changes in (dict(id=str(uuid4())), dict(desired_state='idle'), dict(remaining_seconds=0),
                        dict(remaining_seconds=True), dict(remaining_seconds='30'),
                        dict(remaining_seconds=float('nan')), dict(remaining_seconds=float('inf')), dict(remaining_seconds=3601)):
            with self.subTest(changes=changes):
                self.assertEqual(lease_for({**status, **changes}, id, 0), 0)
        self.assertEqual(lease_for(status, id, 2), 0)
        self.assertEqual(lease_for({**status, 'remaining_seconds': .5}, id, 1), 0)
        self.assertEqual(lease_for([], id, 0), 0)

    def test_lifecycle_idle_message_replace_clear_expire_and_outage(self):
        tick = [0.0]
        route, client = Mock(), Mock()
        client.read.side_effect = [0, 5000, 5000, 0, 4000, 0, 5000, OSError(), 5000]
        run(None, 9, route=route, client=client, clock=lambda: tick[0],
            sleep=lambda seconds: tick.__setitem__(0, tick[0] + seconds))
        self.assertEqual([c.args[0] for c in route.renew.call_args_list],
                         [0, 5000, 5000, 0, 4000, 0, 3000, 0, 1000])
        route.start.assert_called_once()
        route.close.assert_called_once()

    def test_stop_clears_and_backend_failure_cleans_up(self):
        route, client = Mock(), Mock()
        client.read.return_value = 5000
        def stop():
            return client.read.called
        run(None, 30, route=route, client=client, stopped=stop, sleep=lambda _: None)
        route.renew.assert_called_once_with(0)
        route.close.assert_called_once()
        route.reset_mock()
        route.renew.side_effect = OSError()
        with self.assertRaises(OSError):
            run(None, 30, route=route, client=client)
        route.close.assert_called_once()


class StatusClientTests(unittest.TestCase):
    """Exercise actual verified HTTPS, including wrong credentials and TLS identity."""
    @classmethod
    def setUpClass(cls):
        import subprocess
        import ssl
        import http.server
        import threading
        import time
        import flightwall_trust
        cls.trust_uid = patch.object(flightwall_trust, 'ROOT_UID', os.getuid())
        cls.trust_uid.start()
        cls.addClassCleanup(cls.trust_uid.stop)
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.cert = str(Path(cls.tmp.name) / 'cert.pem')
        key = str(Path(cls.tmp.name) / 'key.pem')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', key, '-out', cls.cert, '-days', '1', '-subj', '/CN=Routing Test',
                        '-addext', 'subjectAltName=IP:127.0.0.1'], check=True, capture_output=True)
        os.chmod(cls.cert, 0o444)
        cls.display_id = str(uuid4())

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.server.calls += 1
                code, data = self.server.answer
                if code == 299:
                    # A response that never finishes its headers within the
                    # deadline but stays under the per-read socket timeout.
                    try:
                        self.wfile.write(b'HTTP/1.0 200 OK\r\n')
                        self.wfile.flush()
                        for _ in range(12):
                            time.sleep(.3)
                            self.wfile.write(b'X-Test: slow\r\n')
                            self.wfile.flush()
                    except OSError:
                        pass
                    return
                if self.headers.get('Authorization') != 'Bearer ' + 'a' * 43:
                    code, data = 401, b'{}'
                elif self.path != '/v1/displays/' + cls.display_id:
                    code, data = 404, b'{}'
                self.send_response(code)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                if code == 302:
                    self.send_header('Location', '/redirect-target')
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *_):
                pass

        cls.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        cls.server.calls = 0
        cls.addClassCleanup(cls.server.server_close)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cls.cert, key)
        cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.addClassCleanup(cls.thread.join, 3)
        cls.addClassCleanup(cls.server.shutdown)

    def client(self, **changes):
        from dataclasses import replace
        from routing.lease import StatusClient
        config = Settings('wlan0', '10.42.0.100', '10.42.0.1', 18080,
                          ('93.184.216.34',), '127.0.0.1', self.server.server_port,
                          self.display_id, self.cert, 'a' * 43)
        return StatusClient(replace(config, **changes))

    def setUp(self):
        self.server.answer = (200, json.dumps(dict(id=self.display_id, desired_state='message', remaining_seconds=30)).encode())

    def test_verified_status_and_auth(self):
        self.assertEqual(self.client().read(), 5000)
        self.assertEqual(self.client(token='b' * 43).read(), 0)
        self.assertEqual(self.client(display_id=str(uuid4())).read(), 0)

    def test_optional_attestation_receives_verified_peer_and_does_not_change_lease(self):
        import ssl
        client = self.client()
        proof = Mock()
        client.attestor = proof
        self.assertEqual(client.read(), 5000)
        status, context, peer = proof.observe.call_args.args
        self.assertEqual(status['id'], self.display_id)
        self.assertIs(context, client.ssl_context)
        self.assertEqual(peer, ssl.PEM_cert_to_DER_cert(Path(self.cert).read_text()))
        proof.observe.side_effect = ValueError('malformed local challenge')
        self.assertEqual(client.read(), 5000)

    def test_tls_hostname_mismatch(self):
        import ssl
        with self.assertRaises(ssl.SSLCertVerificationError):
            self.client(control='localhost').read()

    def test_trust_reload_and_invalid_replacement_fail_closed(self):
        import ssl
        import subprocess
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ca = root / 'ca.pem'
            pending = root / 'next.pem'
            old = Path(self.cert).read_bytes()
            other = root / 'other.pem'
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                            '-keyout', str(root / 'other.key'), '-out', str(other),
                            '-days', '1', '-subj', '/CN=Other Routing Test'],
                           check=True, capture_output=True)
            new = other.read_bytes()

            def publish(data):
                pending.write_bytes(data)
                pending.chmod(0o444)
                os.replace(pending, ca)

            publish(old)
            client = self.client(ca_file=str(ca))
            self.assertEqual(client.read(), 5000)
            original = client.ssl_context
            publish(old + new)
            self.assertEqual(client.read(), 5000)
            self.assertIsNot(original, client.ssl_context)
            publish(old + old)
            with self.assertRaises(ValueError):
                client.read()
            publish(new)
            with self.assertRaises(ssl.SSLCertVerificationError):
                client.read()
            publish(old)
            self.assertEqual(client.read(), 5000)

    def test_redirect_not_followed_and_invalid_body_bounded(self):
        self.server.answer = (302, b'{}')
        before = self.server.calls
        self.assertEqual(self.client().read(), 0)
        self.assertEqual(self.server.calls, before + 1)
        for body in (b'x' * 9000, b'{"a":1,"a":2}', b'{"a":NaN}', b'broken'):
            self.server.answer = (200, body)
            if len(body) > 8192:
                self.assertEqual(self.client().read(), 0)
            else:
                with self.assertRaises(ValueError):
                    self.client().read()

    def test_slow_headers_do_not_exceed_total_deadline(self):
        import signal
        import time
        self.server.answer = (299, b'')
        before = time.monotonic()
        self.assertEqual(self.client().read(), 0)
        self.assertLess(time.monotonic() - before, 2.6)
        self.assertEqual(signal.getitimer(signal.ITIMER_REAL), (0.0, 0.0))
        # A subsequent healthy request still works.
        self.setUp()
        self.assertEqual(self.client().read(), 5000)
