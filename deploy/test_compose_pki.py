"""Exercise real crypto, volume permissions and interrupted transactions."""
from contextlib import ExitStack
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import certificates as certs
import compose_pki as pki
import stage


class ComposePkiTests(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.paths = [self.root / name for name in ('pki', 'bridge', 'routing', 'state')]
        self.pki, self.bridge, self.routing, self.state = self.paths
        for path in self.paths:
            path.mkdir()
        if os.geteuid() != 0:
            stack.enter_context(patch.object(pki, 'ROOT_UID', os.geteuid()))
            stack.enter_context(patch.object(stage, 'BRIDGE_UID', os.geteuid()))
            stack.enter_context(patch.object(certs, 'ROOT_UID', os.geteuid()))
            stack.enter_context(patch.object(certs, 'BRIDGE_UID', os.geteuid()))
        self.network = stage.network_settings('test0', '10.99.0.42', '10.99.0.1',
                                              '192.168.56.10', 18080, 18081)

    def run_setup(self, **kwargs):
        pki.reconcile(*self.paths, self.network, 'Synthetic display', **kwargs)

    def snapshot(self):
        return {str(p.relative_to(self.root)): p.read_bytes()
                for p in self.root.rglob('*') if p.is_file()}

    def test_create_restart_and_renew(self):
        self.run_setup()
        before = self.snapshot()
        self.run_setup()
        self.assertEqual(before, self.snapshot())
        self.assertEqual((self.bridge / 'token').read_bytes(), (self.routing / 'token').read_bytes())
        self.assertFalse((self.bridge / 'ca.key').exists())
        self.assertFalse((self.routing / 'ca.key').exists())
        self.run_setup(force=True)
        after = self.snapshot()
        self.assertNotEqual(before['bridge/tls/cert.pem'], after['bridge/tls/cert.pem'])
        self.assertEqual({k: v for k, v in before.items() if not k.startswith('bridge/tls/')},
                         {k: v for k, v in after.items() if not k.startswith('bridge/tls/')})
        self.assertEqual((self.bridge / 'tls/key.pem').stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.bridge / 'tls/key.pem').stat().st_uid, stage.BRIDGE_UID)
        self.assertEqual((self.state).stat().st_mode & 0o777, 0o700)

    def test_refuse_changed_network_and_foreign_token(self):
        self.run_setup()
        before = self.snapshot()
        saved = self.network
        self.network = dict(saved, device='10.99.0.43')
        with self.assertRaises(ValueError):
            self.run_setup(force=True)
        self.assertEqual(before, self.snapshot())
        self.network = saved
        (self.routing / 'token').write_text('X' * 43)
        before = self.snapshot()
        with self.assertRaises(ValueError):
            self.run_setup(force=True)
        self.assertEqual(before, self.snapshot())

    def test_missing_authority_refuses_implicit_replacement(self):
        (self.bridge / 'unexpected').write_text('existing')
        with self.assertRaises(ValueError):
            self.run_setup()
        self.assertFalse((self.pki / 'installation').exists())
        self.assertEqual((self.bridge / 'unexpected').read_text(), 'existing')

    def test_first_boot_interrupted_after_authority_publication(self):
        with patch.object(pki, 'leaf', side_effect=OSError):
            with self.assertRaises(OSError):
                self.run_setup()
        identity = (self.pki / 'installation/identity.json').read_bytes()
        self.run_setup()
        self.assertEqual(identity, (self.pki / 'installation/identity.json').read_bytes())

    def test_incomplete_leaf_candidate_recovers(self):
        self.run_setup()
        before = self.snapshot()
        with patch.object(certs, 'exchange', side_effect=OSError):
            with self.assertRaises(OSError):
                self.run_setup(force=True)
        self.assertTrue((self.bridge / '.tls-pending').exists())
        self.run_setup()
        self.assertFalse((self.bridge / '.tls-pending').exists())
        self.assertEqual(before, self.snapshot())

    def test_after_exchange_crash_preserves_new_generation(self):
        self.run_setup()
        before = self.snapshot()
        original = certs.exchange
        def exchange_then_fail(a, b):
            original(a, b)
            raise OSError('simulated power loss')
        with patch.object(certs, 'exchange', exchange_then_fail):
            with self.assertRaises(OSError):
                self.run_setup(force=True)
        newer = (self.bridge / 'tls/cert.pem').read_bytes()
        self.assertNotEqual(newer, before['bridge/tls/cert.pem'])
        self.run_setup()
        self.assertEqual(newer, (self.bridge / 'tls/cert.pem').read_bytes())

    def test_import_staged_preserves_token_and_ca(self):
        import uuid
        original = self.root / 'original'
        identity = (str(uuid.uuid4()), 'Previously enrolled', 'A' * 43)
        stage.stage(original, self.network, identity, 'v0.1.0-rc.1', b'synthetic compose',
                    chown=os.chown)
        # Simulate the RC1 canonical host path recorded before bind mounting.
        (original / '.env').write_text('FLIGHTWALL_VERSION=v0.1.0-rc.1\n'
                                       'FLIGHTWALL_ROOT=/var/lib/flightwall-display\n')
        before = {str(p.relative_to(original)): p.read_bytes()
                  for p in original.rglob('*') if p.is_file()}
        self.run_setup(source=original)
        self.assertEqual(before['bridge/token'], (self.bridge / 'token').read_bytes())
        self.assertEqual(before['pki/ca.pem'], (self.bridge / 'ca.pem').read_bytes())
        self.assertEqual(before, {str(p.relative_to(original)): p.read_bytes()
                                  for p in original.rglob('*') if p.is_file()})
        with self.assertRaises(ValueError):
            self.run_setup(source=original)

    def test_invalid_scope_and_linked_volume(self):
        with self.assertRaises(ValueError):
            pki.configuration(dict(FLIGHTWALL_INTERFACE='lo', FLIGHTWALL_DEVICE_IP='10.0.0.2',
                                   FLIGHTWALL_LISTENER_IP='10.0.0.1', FLIGHTWALL_CONTROL_IP='192.168.0.1'))
        self.bridge.rmdir()
        self.bridge.symlink_to(self.routing)
        with self.assertRaises(ValueError):
            self.run_setup()

    def test_rotation_candidate_is_private_stable_and_does_not_change_active(self):
        self.run_setup()
        before = self.snapshot()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        candidate = self.pki / 'rotation-candidate'
        self.assertEqual(candidate.stat().st_mode & 0o777, 0o700)
        self.assertEqual((candidate / 'ca.key').stat().st_mode & 0o777, 0o600)
        self.assertNotEqual((candidate / 'ca.pem').read_bytes(),
                            (self.bridge / 'ca.pem').read_bytes())
        self.assertEqual(before, {k: v for k, v in self.snapshot().items()
                                  if not k.startswith('pki/rotation-candidate/')})
        after = self.snapshot()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        self.assertEqual(after, self.snapshot())

    def test_rotation_candidate_retries_interrupted_generation(self):
        self.run_setup()
        before = self.snapshot()
        with patch.object(stage, 'generate_leaf', side_effect=OSError):
            with pki.locked(self.pki), self.assertRaises(OSError):
                pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        self.assertFalse((self.pki / 'rotation-candidate').exists())
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        self.assertTrue((self.pki / 'rotation-candidate').is_dir())
        self.assertEqual(before, {k: v for k, v in self.snapshot().items()
                                  if not k.startswith('pki/rotation-candidate/')})

    def test_rotation_rejects_changed_active_trust_and_candidate_binding(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        binding = self.pki / 'rotation-candidate/binding.json'
        binding.chmod(0o600)
        binding.write_text('{}\n')
        before = self.snapshot()
        with pki.locked(self.pki), self.assertRaises(ValueError):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        self.assertEqual(before, self.snapshot())
        (self.routing / 'ca.pem').unlink()
        stage.write(self.routing / 'ca.pem', b'foreign', 0o444)
        before = self.snapshot()
        with pki.locked(self.pki), self.assertRaises(ValueError):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        self.assertEqual(before, self.snapshot())

    def test_rotation_resumes_after_candidate_publication(self):
        self.run_setup()
        original = certs.fsync_directory

        def fail_after_publish(path):
            if path == self.pki and (self.pki / 'rotation-candidate').exists():
                raise OSError('simulated interruption after publish')
            return original(path)

        with patch.object(certs, 'fsync_directory', side_effect=fail_after_publish):
            with pki.locked(self.pki), self.assertRaises(OSError):
                pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        before = self.snapshot()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        self.assertEqual(before, self.snapshot())

    def test_rotation_rejects_candidate_with_mismatched_key(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        key = self.pki / 'rotation-candidate/ca.key'
        key.write_bytes((self.pki / 'installation/ca.key').read_bytes())
        before = self.snapshot()
        with pki.locked(self.pki), self.assertRaises((ValueError, OSError)):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        self.assertEqual(before, self.snapshot())

    def test_rotation_refuses_incorrect_directory_mode_without_changing_it(self):
        self.run_setup()
        self.bridge.chmod(0o700)
        before = self.snapshot()
        with pki.locked(self.pki), self.assertRaises(ValueError):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        self.assertEqual(self.bridge.stat().st_mode & 0o777, 0o700)
        self.assertEqual(before, self.snapshot())
