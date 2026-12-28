"""Staging regressions; only synthetic enrollment and local OpenSSL operations."""
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import uuid

import stage


class StageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.network = stage.network_settings('test0', '10.99.0.42', '10.99.0.1', '192.168.56.10', 18080, 18081)
        self.identity = (str(uuid.uuid4()), 'Synthetic display', 'A' * 43)
        self.compose = Path(stage.__file__).with_name('compose.yaml').read_bytes()

    def create_old(self):
        source = self.base / 'original'
        source.mkdir(mode=0o700)
        (source / 'credential').write_text(self.identity[2] + '\n')
        (source / 'credential').chmod(0o600)
        old = dict(display_id=self.identity[0], label=self.identity[1], device_source=self.network['device'],
                   device_bind=self.network['listener'], control_bind=self.network['control'], device_port=18080,
                   control_port=18081, token_file='/lab/credential', tls_cert='/lab/server.pem', tls_key='/lab/server.key')
        (source / 'original.json').write_text(json.dumps(old))
        return source, old

    def test_original_preserved_and_new_ca(self):
        source, old = self.create_old()
        before = {p.name: p.read_bytes() for p in source.iterdir()}
        identity = stage.migrated_enrollment(source, self.network)
        self.assertEqual(identity, self.identity)
        root = self.base / 'new'
        real_root = os.geteuid() == 0
        stage.stage(root, self.network, identity, 'v0.1.0-rc.1', self.compose,
                    chown=os.chown if real_root else lambda *_: None)
        self.assertEqual({p.name: p.read_bytes() for p in source.iterdir()}, before)
        self.assertEqual((root / 'bridge/token').read_text().strip(), identity[2])
        self.assertEqual((root / 'routing/token').read_text().strip(), identity[2])
        bridge = json.loads((root / 'bridge/bridge.json').read_text())
        routing = json.loads((root / 'routing/routing.json').read_text())
        self.assertEqual(bridge['display_id'], identity[0])
        self.assertEqual(routing['display_id'], identity[0])
        self.assertEqual(routing['api_hostname'], stage.API_HOST)
        self.assertNotIn('destinations', routing)
        self.assertEqual(bridge['tls_cert'], '/config/cert.pem')
        self.assertEqual(bridge['tls_key'], '/config/key.pem')
        self.assertEqual(routing['ca_file'], '/config/ca.pem')
        self.assertEqual((root / 'compose.yaml').read_bytes(), self.compose)
        self.assertEqual((root / '.env').read_text(), f'FLIGHTWALL_VERSION=v0.1.0-rc.1\nFLIGHTWALL_ROOT={root}\n')
        self.assertEqual(list((root / 'state').iterdir()), [])
        self.assertEqual(sorted(p.name for p in (root / 'pki').iterdir()), ['ca.key', 'ca.pem'])
        self.assertEqual({p.name for p in (root / 'bridge').iterdir()}, {'token', 'cert.pem', 'key.pem', 'bridge.json'})
        self.assertEqual({p.name for p in (root / 'routing').iterdir()}, {'ca.pem', 'token', 'routing.json'})
        for name, mode in {'':0o700, 'bridge':0o755, 'routing':0o700, 'state':0o700, 'pki':0o700,
                           'bridge/token':0o600, 'bridge/key.pem':0o600, 'routing/token':0o600,
                           'pki/ca.key':0o600, 'pki/ca.pem':0o444, 'bridge/cert.pem':0o444,
                           'bridge/bridge.json':0o444, 'routing/routing.json':0o600, 'routing/ca.pem':0o444}.items():
            p = root / name
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), mode, name)
            if real_root:
                owner = stage.BRIDGE_UID if name in ('bridge/token', 'bridge/key.pem') else 0
                self.assertEqual(p.stat().st_uid, owner, name)
        ca = root / 'routing/ca.pem'
        leaf = root / 'bridge/cert.pem'
        self.assertEqual(ca.read_bytes(), (root / 'pki/ca.pem').read_bytes())
        def verify(ip):
            return subprocess.run(['openssl', 'verify', '-purpose', 'sslserver', '-verify_ip', ip, '-CAfile', str(ca), str(leaf)], capture_output=True).returncode
        self.assertEqual(verify(self.network['control']), 0)
        self.assertNotEqual(verify('192.168.56.11'), 0)
        # The retained CA signing key matches its public cert; it is not mounted.
        self.assertEqual(stage.command('openssl', 'x509', '-in', str(ca), '-pubkey', '-noout'),
                         stage.command('openssl', 'pkey', '-in', str(root / 'pki/ca.key'), '-pubout'))

    def test_migration_rejects_scope_change_and_insecure_source(self):
        source, old = self.create_old()
        with self.assertRaises(ValueError):
            stage.migrated_enrollment(source, dict(self.network, device='10.99.0.43'))
        (source / 'credential').chmod(0o644)
        with self.assertRaises(ValueError):
            stage.migrated_enrollment(source, self.network)
        (source / 'credential').chmod(0o600)
        old['token_file'] = '/lab/../credential'
        (source / 'original.json').write_text(json.dumps(old))
        with self.assertRaises(ValueError):
            stage.migrated_enrollment(source, self.network)
        old['token_file'] = '/lab/credential'
        (source / 'original.json').write_text(json.dumps(old))
        (source / 'credential').rename(source / 'other')
        (source / 'credential').symlink_to('other')
        with self.assertRaises(OSError):
            stage.migrated_enrollment(source, self.network)

    def test_refuses_overwrite_and_removes_only_new_partial_stage(self):
        root = self.base / 'existing'
        root.mkdir()
        (root / 'keep').write_text('keep')
        with self.assertRaises(FileExistsError):
            stage.stage(root, self.network, self.identity, 'v1.2.3', self.compose)
        self.assertEqual((root / 'keep').read_text(), 'keep')
        other = self.base / 'new'
        with patch.object(stage, 'generate_pki', side_effect=OSError('synthetic failure')):
            with self.assertRaises(OSError):
                stage.stage(other, self.network, self.identity, 'v1.2.3', self.compose)
        self.assertFalse(other.exists())
        self.assertTrue(root.exists())
        with self.assertRaises(ValueError):
            stage.stage(other, self.network, self.identity, 'latest', self.compose)
        self.assertFalse(other.exists())

    def test_network_rejects_invalid_scope(self):
        args = ('test0', '10.99.0.42', '10.99.0.1', '192.168.56.10', 18080, 18081)
        for i, value in [(0,'lo'), (1,'8.8.8.8'), (2,'10.99.0.42'), (3,'10.99.0.1'), (4,80), (5,65536)]:
            invalid = list(args); invalid[i] = value
            with self.subTest(i=i), self.assertRaises(ValueError):
                stage.network_settings(*invalid)

    def test_preflight_read_only_and_rejects_non_dedicated_scope(self):
        a = [{'ifname':'test0', 'flags':['UP'], 'addr_info':[{'local':self.network['listener'], 'prefixlen':24}]},
             {'ifname':'eth0', 'flags':['UP'], 'addr_info':[{'local':self.network['control'], 'prefixlen':24}]}]
        def result(*args, **kwargs):
            if args[0].endswith('/ip'):
                return json.dumps(a if 'addr' in args else [{'dev':'test0'}]).encode()
            if args[0].endswith('/docker'):
                self.assertIn(args[1], ['compose', 'ps'])
                return b''
            self.assertEqual(args, ('/usr/sbin/nft', '-j', 'list', 'tables'))
            return b'{"nftables":[]}'
        with patch.object(stage, 'command', side_effect=result), patch.object(stage.socket, 'socket') as sock:
            stage.preflight(self.network)
            self.assertEqual(sock.return_value.__enter__.return_value.bind.call_count, 2)
            with self.assertRaises(ValueError):
                stage.preflight(dict(self.network, device='10.98.0.42'))
            with self.assertRaises(ValueError):
                stage.preflight(dict(self.network, control='10.99.0.2'))


if __name__ == '__main__':
    unittest.main()
