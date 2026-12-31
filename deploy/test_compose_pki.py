"""Exercise real crypto, volume permissions and interrupted transactions."""
from contextlib import ExitStack
import base64
import json
import os
from pathlib import Path
import ssl
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

import certificates as certs
import compose_pki as pki
import stage

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'bridge'))
import flightwall_trust
from routing import attestation
from flightwall_bridge.rotation_exchange import RotationExchange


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

    def as_bridge(self, function, *args, **kwargs):
        """Exercise the actual mailbox owner in privileged CI as well as locally."""
        if os.geteuid() != 0 or stage.BRIDGE_UID == 0:
            return function(*args, **kwargs)
        self.root.chmod(0o711)
        previous_group = os.getegid()
        os.setegid(stage.BRIDGE_UID)
        os.seteuid(stage.BRIDGE_UID)
        try:
            return function(*args, **kwargs)
        finally:
            os.seteuid(0)
            os.setegid(previous_group)

    def test_short_lived_ca_can_issue_and_renew_a_bounded_leaf(self):
        def short_authority(path):
            stage.openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-days', '45',
                          '-subj', '/CN=Short FlightWall Test CA', '-keyout', path / 'ca.key',
                          '-out', path / 'ca.pem', '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
                          '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
            (path / 'ca.key').chmod(0o600)
            (path / 'ca.pem').chmod(0o444)

        with patch.object(stage, 'generate_ca', side_effect=short_authority):
            self.run_setup()
        authority = self.pki / 'installation'
        self.assertLessEqual(pki._available_leaf_days(authority / 'ca.pem'), 43)
        self.assertLess(pki._available_leaf_days(self.bridge / 'tls/cert.pem'),
                        pki._available_leaf_days(authority / 'ca.pem'))
        self.assertTrue(certs.valid_for(self.bridge / 'tls/cert.pem', 30 * certs.DAY))
        pki.verify_pair(self.bridge / 'tls/cert.pem', self.bridge / 'tls/key.pem',
                        authority / 'ca.pem', self.network['control'])
        first = (self.bridge / 'tls/cert.pem').read_bytes()
        self.run_setup()
        self.assertEqual((self.bridge / 'tls/cert.pem').read_bytes(), first)
        self.run_setup(force=True)
        self.assertNotEqual((self.bridge / 'tls/cert.pem').read_bytes(), first)

    def test_nearly_expired_ca_keeps_a_still_valid_leaf(self):
        self.run_setup()
        before = (self.bridge / 'tls/cert.pem').read_bytes()
        with patch.object(pki, '_available_leaf_days', return_value=0):
            self.run_setup()
            self.assertEqual((self.bridge / 'tls/cert.pem').read_bytes(), before)
            with self.assertRaises(ValueError):
                self.run_setup(force=True)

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

    def test_discard_aborted_candidate_allows_new_rotation(self):
        self.run_setup()
        original = self.snapshot()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            old_candidate = (self.pki / 'rotation-candidate/ca.pem').read_bytes()
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            pki.stage_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
            pki.abort_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            pki.discard_aborted_rotation(self.pki, self.bridge, self.routing, self.network)
        self.assertFalse((self.pki / 'rotation-candidate').exists())
        self.assertFalse((self.bridge / '.rotation-leaf').exists())
        self.assertEqual(original, self.snapshot())
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        self.assertNotEqual((self.pki / 'rotation-candidate/ca.pem').read_bytes(), old_candidate)
        self.assertEqual((self.bridge / 'ca.pem').read_bytes(), original['bridge/ca.pem'])
        self.assertEqual((self.bridge / 'tls/cert.pem').read_bytes(), original['bridge/tls/cert.pem'])

    def test_discard_refuses_active_or_unexpected_candidate(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            before = self.snapshot()
            with self.assertRaises(ValueError):
                pki.discard_aborted_rotation(self.pki, self.bridge, self.routing, self.network)
            self.assertEqual(before, self.snapshot())
            pki.abort_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            (self.pki / 'rotation-candidate/unexpected').write_text('keep')
            before = self.snapshot()
            with self.assertRaises(ValueError):
                pki.discard_aborted_rotation(self.pki, self.bridge, self.routing, self.network)
            self.assertEqual(before, self.snapshot())

    def test_discard_refuses_unexpected_staged_leaf_contents(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            pki.stage_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
            pki.abort_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            (self.bridge / '.rotation-leaf/generation/unexpected').write_text('keep')
            before = self.snapshot()
            with self.assertRaises(ValueError):
                pki.discard_aborted_rotation(self.pki, self.bridge, self.routing, self.network)
            self.assertEqual(before, self.snapshot())

    def test_discard_rename_crash_recovers_on_next_prepare(self):
        self.run_setup()
        original = self.snapshot()
        candidate = self.pki / 'rotation-candidate'
        pending = self.pki / '.rotation-candidate-pending'
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            old_candidate = (candidate / 'ca.pem').read_bytes()
            real_rename = os.rename

            def rename_then_crash(src, dst):
                real_rename(src, dst)
                if Path(src) == candidate and Path(dst) == pending:
                    raise OSError('simulated power loss')

            with patch.object(pki.os, 'rename', side_effect=rename_then_crash):
                with self.assertRaises(OSError):
                    pki.discard_aborted_rotation(self.pki, self.bridge, self.routing, self.network)
            self.assertFalse(candidate.exists())
            self.assertTrue(pending.is_dir())
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        self.assertFalse(pending.exists())
        self.assertNotEqual((candidate / 'ca.pem').read_bytes(), old_candidate)
        self.assertEqual((self.bridge / 'ca.pem').read_bytes(), original['bridge/ca.pem'])
        self.assertEqual((self.bridge / 'tls/cert.pem').read_bytes(), original['bridge/tls/cert.pem'])

    def test_discard_staged_leaf_rename_crash_retries(self):
        self.run_setup()
        original = self.snapshot()
        prepared = self.bridge / '.rotation-leaf'
        pending = self.bridge / '.rotation-leaf-pending'
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            pki.stage_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
            pki.abort_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            real_rename = os.rename

            def rename_then_crash(src, dst):
                real_rename(src, dst)
                if Path(src) == prepared and Path(dst) == pending:
                    raise OSError('simulated power loss')

            with patch.object(pki.os, 'rename', side_effect=rename_then_crash):
                with self.assertRaises(OSError):
                    pki.discard_aborted_rotation(self.pki, self.bridge, self.routing, self.network)
            self.assertFalse(prepared.exists())
            self.assertTrue(pending.is_dir())
            pki.discard_aborted_rotation(self.pki, self.bridge, self.routing, self.network)
        self.assertFalse(pending.exists())
        self.assertEqual(original, self.snapshot())

    def test_discard_partial_staged_leaf_cleanup_retries(self):
        self.run_setup()
        original = self.snapshot()
        pending = self.bridge / '.rotation-leaf-pending'
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            pki.stage_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
            pki.abort_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            real_rmtree = pki.shutil.rmtree

            def partially_remove(path):
                if Path(path) == pending:
                    (pending / 'generation/cert.pem').unlink()
                    raise OSError('simulated power loss')
                return real_rmtree(path)

            with patch.object(pki.shutil, 'rmtree', side_effect=partially_remove):
                with self.assertRaises(OSError):
                    pki.discard_aborted_rotation(self.pki, self.bridge, self.routing, self.network)
            self.assertTrue(pending.is_dir())
            pki.discard_aborted_rotation(self.pki, self.bridge, self.routing, self.network)
        self.assertFalse(pending.exists())
        self.assertEqual(original, self.snapshot())

    def test_discard_partial_candidate_cleanup_recovers_on_prepare(self):
        self.run_setup()
        original = self.snapshot()
        candidate = self.pki / 'rotation-candidate'
        pending = self.pki / '.rotation-candidate-pending'
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            old_candidate = (candidate / 'ca.pem').read_bytes()
            real_rmtree = pki.shutil.rmtree

            def partially_remove(path):
                if Path(path) == pending:
                    (pending / 'ca.key').unlink()
                    raise OSError('simulated power loss')
                return real_rmtree(path)

            with patch.object(pki.shutil, 'rmtree', side_effect=partially_remove):
                with self.assertRaises(OSError):
                    pki.discard_aborted_rotation(self.pki, self.bridge, self.routing, self.network)
            self.assertFalse(candidate.exists())
            self.assertTrue(pending.is_dir())
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        self.assertFalse(pending.exists())
        self.assertNotEqual((candidate / 'ca.pem').read_bytes(), old_candidate)
        self.assertEqual((self.bridge / 'ca.pem').read_bytes(), original['bridge/ca.pem'])
        self.assertEqual((self.bridge / 'tls/cert.pem').read_bytes(), original['bridge/tls/cert.pem'])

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

    def test_rotation_rejects_same_ca_with_different_pem_format(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        candidate = self.pki / 'rotation-candidate'
        old_ca = (self.pki / 'installation/ca.pem').read_bytes()
        (candidate / 'ca.pem').unlink()
        stage.write(candidate / 'ca.pem', old_ca.replace(b'\n', b'\r\n'), 0o444)
        (candidate / 'ca.key').write_bytes((self.pki / 'installation/ca.key').read_bytes())
        (candidate / 'cert.pem').unlink()
        stage.write(candidate / 'cert.pem', (self.bridge / 'tls/cert.pem').read_bytes(), 0o444)
        (candidate / 'key.pem').write_bytes((self.bridge / 'tls/key.pem').read_bytes())
        before = self.snapshot()
        with pki.locked(self.pki), self.assertRaises(ValueError):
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

    def test_rotation_overlap_preserves_identity_and_active_leaf(self):
        self.run_setup()
        original = self.snapshot()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            bundle = pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        self.assertEqual((self.bridge / 'ca.pem').read_bytes(), bundle)
        self.assertEqual((self.routing / 'ca.pem').read_bytes(), bundle)
        after = self.snapshot()
        for path, value in original.items():
            if path not in ('bridge/ca.pem', 'routing/ca.pem'):
                self.assertEqual(after[path], value, path)
        self.run_setup()
        self.assertEqual(after, self.snapshot())

    def test_rotation_overlap_recovers_at_each_volume_boundary(self):
        for fail_after in (0, 1, 2):
            with self.subTest(fail_after=fail_after):
                # Use isolated fixtures for each interrupted transaction.
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    paths = [root / name for name in ('pki', 'bridge', 'routing', 'state')]
                    for path in paths:
                        path.mkdir()
                    pki.reconcile(*paths, self.network, 'Synthetic display')
                    original_leaf = (paths[1] / 'tls/cert.pem').read_bytes()
                    with pki.locked(paths[0]):
                        pki.prepare_rotation(paths[0], paths[1], paths[2], self.network)
                    calls = [0]
                    original = pki._replace_overlap

                    def interrupted(*args):
                        if calls[0] == fail_after:
                            raise OSError('simulated interruption')
                        calls[0] += 1
                        original(*args)
                        if calls[0] == fail_after and fail_after == 2:
                            raise OSError('simulated interruption')

                    with patch.object(pki, '_replace_overlap', side_effect=interrupted):
                        with pki.locked(paths[0]), self.assertRaises(OSError):
                            pki.install_rotation_overlap(paths[0], paths[1], paths[2], self.network)
                    self.assertTrue((paths[0] / 'rotation-candidate/overlap.json').is_file())
                    pki.reconcile(*paths, self.network, 'Synthetic display')
                    expected = ((paths[0] / 'installation/ca.pem').read_bytes() +
                                (paths[0] / 'rotation-candidate/ca.pem').read_bytes())
                    self.assertEqual((paths[1] / 'ca.pem').read_bytes(), expected)
                    self.assertEqual((paths[2] / 'ca.pem').read_bytes(), expected)
                    self.assertEqual((paths[1] / 'tls/cert.pem').read_bytes(), original_leaf)

    def test_rotation_overlap_refuses_unknown_volume_generation(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        ca = self.routing / 'ca.pem'
        ca.unlink()
        stage.write(ca, b'foreign', 0o444)
        before = self.snapshot()
        with pki.locked(self.pki), self.assertRaises(ValueError):
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        self.assertEqual(before, self.snapshot())
        self.assertFalse((self.pki / 'rotation-candidate/overlap.json').exists())

    def test_rotation_overlap_rejects_changed_service_config_before_writes(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        config = self.routing / 'routing.json'
        config.write_text('{}\n')
        before = self.snapshot()
        with pki.locked(self.pki), self.assertRaises(ValueError):
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        self.assertEqual(before, self.snapshot())
        self.assertFalse((self.pki / 'rotation-candidate/overlap.json').exists())

    def test_rotation_overlap_recovers_during_atomic_replacement(self):
        for failure in ('pending-written', 'target-replaced'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                paths = [root / name for name in ('pki', 'bridge', 'routing', 'state')]
                for path in paths:
                    path.mkdir()
                pki.reconcile(*paths, self.network, 'Synthetic display')
                with pki.locked(paths[0]):
                    pki.prepare_rotation(paths[0], paths[1], paths[2], self.network)
                if failure == 'pending-written':
                    original = stage.write

                    def fail_write(path, *args):
                        original(path, *args)
                        if path.name == '.ca.pem.rotation-pending':
                            raise OSError('interrupted after pending write')

                    fault = patch.object(stage, 'write', side_effect=fail_write)
                else:
                    original = os.replace

                    def fail_replace(source, target):
                        original(source, target)
                        if Path(source).name == '.ca.pem.rotation-pending':
                            raise OSError('interrupted after replacement')

                    fault = patch.object(os, 'replace', side_effect=fail_replace)
                with fault, pki.locked(paths[0]), self.assertRaises(OSError):
                    pki.install_rotation_overlap(paths[0], paths[1], paths[2], self.network)
                pki.reconcile(*paths, self.network, 'Synthetic display')
                expected = ((paths[0] / 'installation/ca.pem').read_bytes() +
                            (paths[0] / 'rotation-candidate/ca.pem').read_bytes())
                self.assertEqual((paths[1] / 'ca.pem').read_bytes(), expected)
                self.assertEqual((paths[2] / 'ca.pem').read_bytes(), expected)
                self.assertFalse((paths[1] / '.ca.pem.rotation-pending').exists())

    def test_rotation_overlap_rejects_unsafe_pending_file(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
        old_bridge = (self.bridge / 'ca.pem').read_bytes()
        old_routing = (self.routing / 'ca.pem').read_bytes()
        pending = self.bridge / '.ca.pem.rotation-pending'
        stage.write(pending, b'unexpected', 0o644)
        with pki.locked(self.pki), self.assertRaises(ValueError):
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        self.assertTrue(pending.exists())
        self.assertEqual((self.bridge / 'ca.pem').read_bytes(), old_bridge)
        self.assertEqual((self.routing / 'ca.pem').read_bytes(), old_routing)

    def test_abort_overlap_restores_old_trust_without_deleting_candidate(self):
        self.run_setup()
        original = self.snapshot()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            pki.abort_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        after = self.snapshot()
        for path, value in original.items():
            self.assertEqual(after[path], value, path)
        candidate = self.pki / 'rotation-candidate'
        self.assertTrue((candidate / 'ca.key').is_file())
        self.assertFalse((candidate / 'overlap.json').exists())
        self.assertFalse((candidate / 'rollback.json').exists())
        with pki.locked(self.pki), self.assertRaises(ValueError):
            pki.abort_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        self.run_setup()

    def test_abort_overlap_refuses_pending_leaf_switch(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        candidate = self.pki / 'rotation-candidate'
        stage.write(candidate / 'switch.json', b'{}\n', 0o600)
        before = self.snapshot()
        with pki.locked(self.pki), self.assertRaises(ValueError):
            pki.abort_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        self.assertEqual(before, self.snapshot())
        self.assertFalse((candidate / 'rollback.json').exists())

    def test_overlap_and_staging_refuse_other_rotation_transitions(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        candidate = self.pki / 'rotation-candidate'
        for name in ('rollback.json', 'switch.json', 'switch-rollback.json'):
            with self.subTest(name=name):
                marker = candidate / name
                stage.write(marker, b'{}\n', 0o600)
                before = self.snapshot()
                with pki.locked(self.pki):
                    with self.assertRaises(ValueError):
                        pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
                    with self.assertRaises(ValueError):
                        pki.stage_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
                self.assertEqual(before, self.snapshot())
                marker.unlink()

    def test_abort_overlap_does_not_require_candidate_private_material(self):
        self.run_setup()
        old = (self.pki / 'installation/ca.pem').read_bytes()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        candidate = self.pki / 'rotation-candidate'
        for name in ('ca.key', 'cert.pem', 'key.pem'):
            (candidate / name).unlink()
        with pki.locked(self.pki):
            pki.abort_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        self.assertEqual((self.bridge / 'ca.pem').read_bytes(), old)
        self.assertEqual((self.routing / 'ca.pem').read_bytes(), old)
        self.assertTrue((candidate / 'ca.pem').is_file())
        self.run_setup()

    def test_reconcile_cancels_overlap_if_candidate_private_material_is_lost(self):
        self.run_setup()
        old = (self.pki / 'installation/ca.pem').read_bytes()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        candidate = self.pki / 'rotation-candidate'
        (candidate / 'ca.key').unlink()
        self.run_setup()
        self.assertEqual((self.bridge / 'ca.pem').read_bytes(), old)
        self.assertEqual((self.routing / 'ca.pem').read_bytes(), old)
        self.assertFalse((candidate / 'overlap.json').exists())
        self.assertFalse((candidate / 'rollback.json').exists())

    def test_reconcile_does_not_overwrite_foreign_trust_during_overlap(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        ca = self.routing / 'ca.pem'
        ca.unlink()
        stage.write(ca, b'foreign', 0o444)
        before = self.snapshot()
        with self.assertRaises(ValueError):
            self.run_setup()
        self.assertEqual(before, self.snapshot())

    def test_abort_overlap_recovers_after_interrupted_volume_changes(self):
        for fail_after in (0, 1, 2):
            with self.subTest(fail_after=fail_after), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                paths = [root / name for name in ('pki', 'bridge', 'routing', 'state')]
                for path in paths:
                    path.mkdir()
                pki.reconcile(*paths, self.network, 'Synthetic display')
                old = (paths[0] / 'installation/ca.pem').read_bytes()
                with pki.locked(paths[0]):
                    pki.prepare_rotation(paths[0], paths[1], paths[2], self.network)
                    pki.install_rotation_overlap(paths[0], paths[1], paths[2], self.network)
                calls = [0]
                original = pki._replace_overlap

                def interrupted(*args):
                    if calls[0] == fail_after:
                        raise OSError('simulated interruption')
                    calls[0] += 1
                    original(*args)
                    if calls[0] == fail_after and fail_after == 2:
                        raise OSError('simulated interruption')

                with patch.object(pki, '_replace_overlap', side_effect=interrupted):
                    with pki.locked(paths[0]), self.assertRaises(OSError):
                        pki.abort_rotation_overlap(paths[0], paths[1], paths[2], self.network)
                self.assertTrue((paths[0] / 'rotation-candidate/rollback.json').is_file())
                pki.reconcile(*paths, self.network, 'Synthetic display')
                self.assertEqual((paths[1] / 'ca.pem').read_bytes(), old)
                self.assertEqual((paths[2] / 'ca.pem').read_bytes(), old)
                self.assertFalse((paths[0] / 'rotation-candidate/overlap.json').exists())
                self.assertFalse((paths[0] / 'rotation-candidate/rollback.json').exists())

    def test_abort_overlap_recovers_after_overlap_marker_removal(self):
        self.run_setup()
        old = (self.pki / 'installation/ca.pem').read_bytes()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        candidate = self.pki / 'rotation-candidate'
        original = certs.fsync_directory

        def interrupted(path):
            if path == candidate and not (candidate / 'overlap.json').exists() and \
                    (candidate / 'rollback.json').exists():
                raise OSError('interrupted after overlap marker removal')
            return original(path)

        with patch.object(certs, 'fsync_directory', side_effect=interrupted):
            with pki.locked(self.pki), self.assertRaises(OSError):
                pki.abort_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        self.assertFalse((candidate / 'overlap.json').exists())
        self.assertTrue((candidate / 'rollback.json').is_file())
        self.run_setup()
        self.assertEqual((self.bridge / 'ca.pem').read_bytes(), old)
        self.assertEqual((self.routing / 'ca.pem').read_bytes(), old)
        self.assertFalse((candidate / 'rollback.json').exists())

    def test_recovery_rolls_back_trust_before_reporting_missing_old_signing_key(self):
        self.run_setup()
        old = (self.pki / 'installation/ca.pem').read_bytes()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        with patch.object(pki, '_replace_overlap', side_effect=OSError):
            with pki.locked(self.pki), self.assertRaises(OSError):
                pki.abort_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        (self.pki / 'installation/ca.key').unlink()
        with self.assertRaises(FileNotFoundError):
            self.run_setup()
        self.assertEqual((self.bridge / 'ca.pem').read_bytes(), old)
        self.assertEqual((self.routing / 'ca.pem').read_bytes(), old)
        self.assertFalse((self.pki / 'rotation-candidate/rollback.json').exists())

    def test_rotation_leaf_stays_private_and_does_not_change_live_leaf(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            before = self.snapshot()
            pki.stage_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
        prepared = self.bridge / '.rotation-leaf'
        self.assertEqual(prepared.stat().st_mode & 0o777, 0o700)
        self.assertEqual((prepared / 'generation/key.pem').stat().st_uid, stage.BRIDGE_UID)
        after = self.snapshot()
        self.assertEqual(before, {k: v for k, v in after.items()
                                  if not k.startswith('bridge/.rotation-leaf/')})
        with pki.locked(self.pki):
            pki.stage_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
        self.assertEqual(after, self.snapshot())

    def test_rotation_leaf_requires_completed_overlap(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            before = self.snapshot()
            with self.assertRaises(FileNotFoundError):
                pki.stage_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
        self.assertEqual(before, self.snapshot())
        self.assertFalse((self.bridge / '.rotation-leaf').exists())

    def test_rotation_leaf_recovers_after_interrupted_staging(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        active = (self.bridge / 'tls/cert.pem').read_bytes()
        original = stage.write

        def interrupted(path, *args):
            original(path, *args)
            if path.parent.name == 'generation' and path.name == 'cert.pem':
                raise OSError('interrupted during leaf staging')

        with patch.object(stage, 'write', side_effect=interrupted):
            with pki.locked(self.pki), self.assertRaises(OSError):
                pki.stage_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
        with pki.locked(self.pki):
            pki.stage_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
        self.assertEqual((self.bridge / 'tls/cert.pem').read_bytes(), active)
        self.assertTrue((self.bridge / '.rotation-leaf/generation/cert.pem').is_file())

    def test_rotation_leaf_rejects_foreign_staged_generation(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            pki.stage_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
        cert = self.bridge / '.rotation-leaf/generation/cert.pem'
        cert.unlink()
        stage.write(cert, b'foreign', 0o444)
        before = self.snapshot()
        with pki.locked(self.pki), self.assertRaises(ValueError):
            pki.stage_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
        self.assertEqual(before, self.snapshot())

    def test_rotation_leaf_rejects_unexpected_staging_contents(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            pki.stage_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
        unexpected = self.bridge / '.rotation-leaf/generation/unexpected'
        unexpected.write_text('foreign')
        before = self.snapshot()
        with pki.locked(self.pki), self.assertRaises(ValueError):
            pki.stage_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
        self.assertEqual(before, self.snapshot())

    def test_rotation_leaf_refuses_symlinked_pending_directory(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        pending = self.bridge / '.rotation-leaf-pending'
        pending.symlink_to(self.root, target_is_directory=True)
        with pki.locked(self.pki), self.assertRaises(ValueError):
            pki.stage_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
        self.assertTrue(pending.is_symlink())
        self.assertFalse((self.bridge / '.rotation-leaf').exists())

    def test_internal_leaf_switch_is_atomic_and_preserves_old_generation(self):
        self.run_setup()
        old_leaf = (self.bridge / 'tls/cert.pem').read_bytes()
        token = (self.bridge / 'token').read_bytes()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            bundle = pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            pki.switch_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
        candidate = self.pki / 'rotation-candidate'
        self.assertEqual((self.bridge / 'tls/cert.pem').read_bytes(), (candidate / 'cert.pem').read_bytes())
        self.assertEqual((self.bridge / '.rotation-leaf/generation/cert.pem').read_bytes(), old_leaf)
        self.assertEqual((self.bridge / 'token').read_bytes(), token)
        self.assertEqual((self.bridge / 'ca.pem').read_bytes(), bundle)
        self.assertTrue((candidate / 'switch.json').is_file())
        before = self.snapshot()
        self.run_setup()
        self.assertEqual(before, self.snapshot())
        with self.assertRaises(ValueError):
            self.run_setup(force=True)
        self.assertEqual(before, self.snapshot())
        with pki.locked(self.pki), self.assertRaises(ValueError):
            pki.abort_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        self.assertEqual(before, self.snapshot())

    def test_internal_leaf_switch_recovers_before_and_after_exchange(self):
        for after_exchange in (False, True):
            with self.subTest(after_exchange=after_exchange), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                paths = [root / name for name in ('pki', 'bridge', 'routing', 'state')]
                for path in paths:
                    path.mkdir()
                pki.reconcile(*paths, self.network, 'Synthetic display')
                old_leaf = (paths[1] / 'tls/cert.pem').read_bytes()
                with pki.locked(paths[0]):
                    pki.prepare_rotation(paths[0], paths[1], paths[2], self.network)
                    pki.install_rotation_overlap(paths[0], paths[1], paths[2], self.network)
                original = certs.exchange

                def interrupted(left, right):
                    if after_exchange:
                        original(left, right)
                    raise OSError('interrupted around leaf exchange')

                with patch.object(certs, 'exchange', side_effect=interrupted):
                    with pki.locked(paths[0]), self.assertRaises(OSError):
                        pki.switch_rotation_leaf(paths[0], paths[1], paths[2], self.network)
                marker = paths[0] / 'rotation-candidate/switch.json'
                self.assertTrue(marker.is_file())
                pki.reconcile(*paths, self.network, 'Synthetic display')
                self.assertEqual((paths[1] / 'tls/cert.pem').read_bytes(),
                                 (paths[0] / 'rotation-candidate/cert.pem').read_bytes())
                self.assertEqual((paths[1] / '.rotation-leaf/generation/cert.pem').read_bytes(), old_leaf)

    def test_switch_recovery_refuses_tampered_journal(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        with patch.object(certs, 'exchange', side_effect=OSError):
            with pki.locked(self.pki), self.assertRaises(OSError):
                pki.switch_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
        marker = self.pki / 'rotation-candidate/switch.json'
        marker.write_text('{}\n')
        before = self.snapshot()
        with self.assertRaises(ValueError):
            self.run_setup()
        self.assertEqual(before, self.snapshot())

    def test_switch_recovery_uses_public_roots_when_signing_keys_are_missing(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        original = certs.exchange

        def interrupted_after_exchange(left, right):
            original(left, right)
            raise OSError('interrupted after exchange')

        with patch.object(certs, 'exchange', side_effect=interrupted_after_exchange):
            with pki.locked(self.pki), self.assertRaises(OSError):
                pki.switch_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
        candidate = self.pki / 'rotation-candidate'
        expected = (candidate / 'cert.pem').read_bytes()
        for path in (candidate / 'ca.key', candidate / 'cert.pem', candidate / 'key.pem',
                     self.pki / 'installation/ca.key'):
            path.unlink()
        self.run_setup()
        self.assertEqual((self.bridge / 'tls/cert.pem').read_bytes(), expected)
        self.assertTrue((candidate / 'switch.json').is_file())

    def test_switch_recovery_does_not_start_without_signing_keys(self):
        self.run_setup()
        old_leaf = (self.bridge / 'tls/cert.pem').read_bytes()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
        with patch.object(certs, 'exchange', side_effect=OSError):
            with pki.locked(self.pki), self.assertRaises(OSError):
                pki.switch_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
        (self.pki / 'rotation-candidate/ca.key').unlink()
        self.run_setup()
        self.assertEqual((self.bridge / 'tls/cert.pem').read_bytes(), old_leaf)
        old_ca = (self.pki / 'installation/ca.pem').read_bytes()
        self.assertEqual((self.bridge / 'ca.pem').read_bytes(), old_ca)
        self.assertEqual((self.routing / 'ca.pem').read_bytes(), old_ca)
        self.assertFalse((self.pki / 'rotation-candidate/switch.json').exists())

    def test_abort_leaf_switch_restores_old_leaf_and_trust(self):
        self.run_setup()
        original = self.snapshot()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            pki.switch_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
            pki.abort_rotation_leaf_switch(self.pki, self.bridge, self.routing, self.network)
        after = self.snapshot()
        for path, value in original.items():
            self.assertEqual(after[path], value, path)
        candidate = self.pki / 'rotation-candidate'
        self.assertFalse((candidate / 'switch.json').exists())
        self.assertFalse((candidate / 'switch-rollback.json').exists())
        self.assertFalse((candidate / 'overlap.json').exists())
        self.assertTrue((candidate / 'ca.key').exists())
        self.run_setup()

    def test_abort_leaf_switch_recovers_around_exchange(self):
        for after_exchange in (False, True):
            with self.subTest(after_exchange=after_exchange), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                paths = [root / name for name in ('pki', 'bridge', 'routing', 'state')]
                for path in paths:
                    path.mkdir()
                pki.reconcile(*paths, self.network, 'Synthetic display')
                old_ca = (paths[0] / 'installation/ca.pem').read_bytes()
                old_leaf = (paths[1] / 'tls/cert.pem').read_bytes()
                with pki.locked(paths[0]):
                    pki.prepare_rotation(paths[0], paths[1], paths[2], self.network)
                    pki.install_rotation_overlap(paths[0], paths[1], paths[2], self.network)
                    pki.switch_rotation_leaf(paths[0], paths[1], paths[2], self.network)
                original = certs.exchange

                def interrupted(left, right):
                    if after_exchange:
                        original(left, right)
                    raise OSError('interrupted during rollback exchange')

                with patch.object(certs, 'exchange', side_effect=interrupted):
                    with pki.locked(paths[0]), self.assertRaises(OSError):
                        pki.abort_rotation_leaf_switch(paths[0], paths[1], paths[2], self.network)
                pki.reconcile(*paths, self.network, 'Synthetic display')
                self.assertEqual((paths[1] / 'tls/cert.pem').read_bytes(), old_leaf)
                self.assertEqual((paths[1] / 'ca.pem').read_bytes(), old_ca)
                self.assertEqual((paths[2] / 'ca.pem').read_bytes(), old_ca)
                self.assertFalse((paths[0] / 'rotation-candidate/switch-rollback.json').exists())

    def test_abort_leaf_switch_recovers_after_switch_marker_removal(self):
        self.run_setup()
        old_ca = (self.pki / 'installation/ca.pem').read_bytes()
        old_leaf = (self.bridge / 'tls/cert.pem').read_bytes()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            pki.switch_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
        with patch.object(pki, '_replace_overlap', side_effect=OSError):
            with pki.locked(self.pki), self.assertRaises(OSError):
                pki.abort_rotation_leaf_switch(self.pki, self.bridge, self.routing, self.network)
        candidate = self.pki / 'rotation-candidate'
        self.assertFalse((candidate / 'switch.json').exists())
        self.assertTrue((candidate / 'switch-rollback.json').exists())
        self.run_setup()
        self.assertEqual((self.bridge / 'tls/cert.pem').read_bytes(), old_leaf)
        self.assertEqual((self.bridge / 'ca.pem').read_bytes(), old_ca)
        self.assertEqual((self.routing / 'ca.pem').read_bytes(), old_ca)
        self.assertFalse((candidate / 'switch-rollback.json').exists())

    def test_leaf_rollback_allows_expired_new_leaf_but_refuses_expired_old_leaf(self):
        for expired in ('new', 'old'):
            with self.subTest(expired=expired), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                paths = [root / name for name in ('pki', 'bridge', 'routing', 'state')]
                for path in paths:
                    path.mkdir()
                pki.reconcile(*paths, self.network, 'Synthetic display')
                old_leaf = (paths[1] / 'tls/cert.pem').read_bytes()
                with pki.locked(paths[0]):
                    pki.prepare_rotation(paths[0], paths[1], paths[2], self.network)
                    pki.install_rotation_overlap(paths[0], paths[1], paths[2], self.network)
                    pki.switch_rotation_leaf(paths[0], paths[1], paths[2], self.network)
                new_leaf = (paths[1] / 'tls/cert.pem').read_bytes()
                original = pki.verify_pair

                def simulate_expiry(cert, key, ca, address=None, *, check_time=True):
                    if check_time and address is not None:
                        selected = paths[0] / ('rotation-candidate/ca.pem' if expired == 'new'
                                               else 'installation/ca.pem')
                        if ca == selected:
                            raise ValueError('simulated expired leaf')
                    return original(cert, key, ca, address, check_time=check_time)

                with patch.object(pki, 'verify_pair', side_effect=simulate_expiry):
                    if expired == 'new':
                        with pki.locked(paths[0]):
                            pki.abort_rotation_leaf_switch(paths[0], paths[1], paths[2], self.network)
                        self.assertEqual((paths[1] / 'tls/cert.pem').read_bytes(), old_leaf)
                    else:
                        with pki.locked(paths[0]), self.assertRaises(ValueError):
                            pki.abort_rotation_leaf_switch(paths[0], paths[1], paths[2], self.network)
                        self.assertEqual((paths[1] / 'tls/cert.pem').read_bytes(), new_leaf)
                        self.assertFalse((paths[0] / 'rotation-candidate/switch-rollback.json').exists())

    def test_mailbox_checks_owner_and_publishes_bounded_challenges(self):
        mailbox = self.root / 'exchange'
        mailbox.mkdir(mode=0o700)
        pki.initialize_rotation_exchange(mailbox)
        challenge_path = self.bridge / 'rotation-challenge.json'
        exchange = self.as_bridge(RotationExchange, mailbox, challenge_path, root_uid=pki.ROOT_UID)
        self.assertIsNone(pki.read_rotation_message(mailbox, 'registration'))
        self.as_bridge(exchange.publish, 'registration', {'registration': 'test'})
        self.assertEqual(pki.read_rotation_message(mailbox, 'registration'), {'registration': 'test'})
        pki.publish_ha_challenge(self.bridge, {'nonce': 'one'})
        self.assertEqual(self.as_bridge(exchange.challenge), {'nonce': 'one'})
        pki.publish_ha_challenge(self.bridge, {'nonce': 'two'})
        self.assertEqual(self.as_bridge(exchange.challenge), {'nonce': 'two'})
        pki._publish_ha_data(self.bridge, 'identity', {'public_key': 'a' * 43})
        self.assertEqual(self.as_bridge(exchange.identity), {'public_key': 'a' * 43})
        (mailbox / 'registration.json').unlink()
        (mailbox / 'registration.json').symlink_to(challenge_path)
        with self.assertRaises(OSError):
            pki.read_rotation_message(mailbox, 'registration')

    def test_pin_registration_requires_possession_and_refuses_replacement(self):
        self.run_setup()
        installation = self.pki / 'installation'
        identity = stage.strict_json((installation / 'identity.json').read_bytes())
        key = self.root / 'registration-key'
        stage.openssl('genpkey', '-algorithm', 'ED25519', '-out', key)
        public = stage.openssl('pkey', '-in', key, '-pubout', '-outform', 'DER')
        encode = lambda value: base64.urlsafe_b64encode(value).rstrip(b'=').decode()
        record = {'version': 1, 'display_id': identity['display_id'],
                  'active_ca_sha256': pki._certificate_sha256(installation / 'ca.pem'),
                  'public_key': encode(public[len(pki.ED25519_PUBLIC_DER_PREFIX):])}
        message = self.root / 'registration-message'
        sig = self.root / 'registration-signature'
        stage.write(message, pki.HA_REGISTRATION_DOMAIN + json.dumps(
            record, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii'), 0o600)
        stage.openssl('pkeyutl', '-sign', '-rawin', '-inkey', key, '-in', message, '-out', sig)
        proof = {**record, 'signature': encode(sig.read_bytes())}
        with pki.locked(self.pki):
            for altered in ({**proof, 'signature': encode(b'x' * 64)},
                            {**proof, 'display_id': str(uuid4())},
                            {**proof, 'active_ca_sha256': 'f' * 64}):
                with self.assertRaises(ValueError):
                    pki.pin_ha_identity(self.pki, self.network, altered)
                self.assertFalse((installation / 'ha-identity.pub').exists())
            pki.pin_ha_identity(self.pki, self.network, proof)
            pki.pin_ha_identity(self.pki, self.network, proof)
            self.assertEqual((installation / 'ha-identity.pub').read_text().strip(), record['public_key'])

    def test_ha_proof_requires_pinned_key_fresh_controller_and_exact_challenge(self):
        self.run_setup()
        stage.write(self.state / 'owner-id', b'a' * 32, 0o600)
        boot, now = str(uuid4()), 1_000_000_000
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            request = pki.issue_rotation_challenge(*self.paths, self.network, boot_id=boot, now=now)
        context = flightwall_trust.combined_context((self.routing / 'ca.pem').read_bytes())
        leaf = stage.openssl('x509', '-in', self.bridge / 'tls/cert.pem', '-outform', 'DER')
        epoch = str(uuid4())
        status = {'id': request['display_id'], 'epoch': epoch,
                  'tls': {'reload_ok': True, 'trusted_ca_sha256': request['roots'],
                          'active_ca_sha256': request['active_ca_sha256']}}
        with patch.object(attestation, 'ROOT_UID', pki.ROOT_UID):
            reporter = attestation.RotationAttestor(self.state, request['display_id'], boot_id=boot,
                                                    clock=lambda: now + 1_000_000_000)
            reporter.observe(status, context, leaf)
        challenge = {**request, 'purpose': 'ha_ca_rotation', 'phase': 'before', 'bridge_epoch': epoch}
        message = pki.HA_EVIDENCE_DOMAIN + json.dumps(challenge, sort_keys=True,
                     separators=(',', ':'), ensure_ascii=True).encode('ascii')
        key, text, signature = (self.root / name for name in ('ha-test-key', 'ha-message', 'ha-signature'))
        stage.openssl('genpkey', '-algorithm', 'ED25519', '-out', key)
        public_der = stage.openssl('pkey', '-in', key, '-pubout', '-outform', 'DER')
        self.assertEqual(public_der[:len(pki.ED25519_PUBLIC_DER_PREFIX)], pki.ED25519_PUBLIC_DER_PREFIX)
        public = base64.urlsafe_b64encode(public_der[len(pki.ED25519_PUBLIC_DER_PREFIX):]).rstrip(b'=').decode()
        stage.write(text, message, 0o600)
        stage.openssl('pkeyutl', '-sign', '-rawin', '-inkey', key, '-in', text, '-out', signature)
        encoded_signature = base64.urlsafe_b64encode(signature.read_bytes()).rstrip(b'=').decode()
        evidence = {'challenge': challenge, 'public_key': public, 'signature': encoded_signature}
        pin = self.pki / 'installation/ha-identity.pub'
        current = now + 1_000_000_001
        mailbox = self.root / 'exchange'
        mailbox.mkdir(mode=0o700)
        pki.initialize_rotation_exchange(mailbox)
        exchange = self.as_bridge(RotationExchange, mailbox, self.bridge / 'rotation-challenge.json',
                                  root_uid=pki.ROOT_UID)
        with pki.locked(self.pki):
            self.assertEqual(pki.ha_rotation_challenge(*self.paths, self.network,
                             boot_id=boot, now=current), challenge)
            with self.assertRaises(FileNotFoundError):
                pki.verify_ha_rotation_evidence(*self.paths, self.network, evidence, boot_id=boot, now=current)
            stage.write(pin, (public + '\n').encode(), 0o600)
            self.assertEqual(pki.rotation_tick(*self.paths, mailbox, self.network,
                                               boot_id=boot, now=current), 'awaiting_home_assistant')
            self.assertEqual(self.as_bridge(exchange.challenge), challenge)
            verified = pki.verify_ha_rotation_evidence(*self.paths, self.network, evidence,
                                                       boot_id=boot, now=current)
            self.assertEqual(verified['nonce'], request['nonce'])
            for altered in (
                {**evidence, 'challenge': {**challenge, 'version': True}},
                {**evidence, 'challenge': {**challenge, 'bridge_epoch': str(uuid4())}},
                {**evidence, 'challenge': {**challenge, 'phase': 'after'}},
                {**evidence, 'public_key': base64.urlsafe_b64encode(b'z' * 32).rstrip(b'=').decode()},
                {**evidence, 'signature': base64.urlsafe_b64encode(b'z' * 64).rstrip(b'=').decode()},
                {**evidence, 'signature': '!'},
            ):
                with self.subTest(altered=altered), self.assertRaises(ValueError):
                    pki.verify_ha_rotation_evidence(*self.paths, self.network, altered,
                                                    boot_id=boot, now=current)
            with self.assertRaises(ValueError):
                pki.verify_ha_rotation_evidence(*self.paths, self.network, evidence,
                                                boot_id=boot, now=now + 17_000_000_000)
            used = self.pki / 'rotation-candidate' / ('used-ha-' + request['nonce'] + '.json')
            pki.atomic_file(used, pki.json_bytes({'nonce': request['nonce']}), 0o600)
            with self.assertRaises(ValueError):
                pki.ha_rotation_challenge(*self.paths, self.network, boot_id=boot, now=current)
            with self.assertRaises(ValueError):
                pki.verify_ha_rotation_evidence(*self.paths, self.network, evidence,
                                                boot_id=boot, now=current)
            used.unlink()
            controller_used = self.pki / 'rotation-candidate' / ('used-controller-' + request['nonce'] + '.json')
            pki.atomic_file(controller_used, pki.json_bytes({'nonce': request['nonce']}), 0o600)
            with self.assertRaises(ValueError):
                pki.verify_ha_rotation_evidence(*self.paths, self.network, evidence,
                                                boot_id=boot, now=current)
            controller_used.unlink()
            original_openssl = stage.openssl
            challenge_path = self.state / pki.ROTATION_CHALLENGE
            original_challenge = challenge_path.read_bytes()

            def mutate_after_verify(*args):
                result = original_openssl(*args)
                if args[:2] == ('pkeyutl', '-verify'):
                    changed = {**request, 'nonce': 'f' * 64}
                    challenge_path.write_bytes(pki.json_bytes(changed))
                return result

            with patch.object(stage, 'openssl', side_effect=mutate_after_verify):
                with self.assertRaises(ValueError):
                    pki.verify_ha_rotation_evidence(*self.paths, self.network, evidence,
                                                    boot_id=boot, now=current)
            challenge_path.write_bytes(original_challenge)
            original_pin = pin.read_bytes()

            def change_pin_after_verify(*args):
                result = original_openssl(*args)
                if args[:2] == ('pkeyutl', '-verify'):
                    pin.write_text(base64.urlsafe_b64encode(b'z' * 32).rstrip(b'=').decode() + '\n')
                return result

            with patch.object(stage, 'openssl', side_effect=change_pin_after_verify):
                with self.assertRaises(ValueError):
                    pki.verify_ha_rotation_evidence(*self.paths, self.network, evidence,
                                                    boot_id=boot, now=current)
            pin.write_bytes(original_pin)
            self.assertEqual(pki.verify_ha_rotation_evidence(*self.paths, self.network, evidence,
                                                            boot_id=boot, now=current)['nonce'], request['nonce'])
            verify_ha = pki.verify_ha_rotation_evidence

            def change_pin_after_evidence(*args, **kwargs):
                result = verify_ha(*args, **kwargs)
                pin.write_text(base64.urlsafe_b64encode(b'z' * 32).rstrip(b'=').decode() + '\n')
                return result

            with patch.object(pki, 'verify_ha_rotation_evidence', side_effect=change_pin_after_evidence):
                with self.assertRaises(ValueError):
                    pki.acknowledged_rotation_switch(*self.paths, self.network, evidence,
                                                     boot_id=boot, now=current)
            self.assertFalse(used.exists())
            self.assertFalse(controller_used.exists())
            pin.write_bytes(original_pin)
            with patch.object(pki, 'switch_rotation_leaf', return_value=b'switched') as switch:
                self.assertEqual(pki.acknowledged_rotation_switch(*self.paths, self.network, evidence,
                                                                 boot_id=boot, now=current), b'switched')
                switch.assert_called_once()
                with self.assertRaises(ValueError):
                    pki.acknowledged_rotation_switch(*self.paths, self.network, evidence,
                                                     boot_id=boot, now=current)
            used.unlink()
            controller_used.unlink()
            old_leaf = (self.bridge / 'tls/cert.pem').read_bytes()
            self.as_bridge(exchange.publish, 'acknowledgment', evidence)
            self.assertEqual(pki.rotation_tick(*self.paths, mailbox, self.network,
                                               boot_id=boot, now=current), 'switched')
            self.assertNotEqual((self.bridge / 'tls/cert.pem').read_bytes(), old_leaf)
            self.assertTrue(used.is_file())
            self.assertTrue(controller_used.is_file())
            self.assertEqual(pki.rotation_tick(*self.paths, mailbox, self.network,
                                               boot_id=boot, now=current + 1), 'awaiting_controller')
            new_ca = (self.pki / 'rotation-candidate/ca.pem').read_bytes()
            new_hash = pki._certificate_sha256(self.pki / 'rotation-candidate/ca.pem')
            next_time = current + 2
            reporter.clock = lambda: next_time
            new_status = {**status, 'tls': {**status['tls'], 'active_ca_sha256': new_hash}}
            new_leaf = stage.openssl('x509', '-in', self.bridge / 'tls/cert.pem', '-outform', 'DER')
            with patch.object(attestation, 'ROOT_UID', pki.ROOT_UID):
                reporter.observe(new_status, context, new_leaf)
            after = pki.ha_rotation_challenge(*self.paths, self.network, boot_id=boot,
                                              now=next_time, after_switch=True)
            text.write_bytes(pki.HA_EVIDENCE_DOMAIN + json.dumps(
                after, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii'))
            stage.openssl('pkeyutl', '-sign', '-rawin', '-inkey', key, '-in', text, '-out', signature)
            self.as_bridge(exchange.publish, 'acknowledgment', {'challenge': after, 'public_key': public,
                           'signature': base64.urlsafe_b64encode(signature.read_bytes()).rstrip(b'=').decode()})
            self.assertEqual(pki.rotation_tick(*self.paths, mailbox, self.network,
                                               boot_id=boot, now=next_time), 'retired')
            self.assertEqual((self.pki / 'installation/ca.pem').read_bytes(), new_ca)
            self.assertEqual((self.bridge / 'ca.pem').read_bytes(), new_ca)
            self.assertEqual((self.routing / 'ca.pem').read_bytes(), new_ca)
            self.assertFalse((self.pki / 'rotation-candidate').exists())
        self.run_setup()

    def test_background_discards_incomplete_candidate_after_verified_rollback(self):
        self.run_setup()
        stage.write(self.state / 'owner-id', b'a' * 32, 0o600)
        pin = base64.urlsafe_b64encode(b'x' * 32).rstrip(b'=') + b'\n'
        stage.write(self.pki / 'installation/ha-identity.pub', pin, 0o600)
        mailbox = self.root / 'exchange'
        mailbox.mkdir(mode=0o700)
        pki.initialize_rotation_exchange(mailbox)
        old_ca = (self.bridge / 'ca.pem').read_bytes()
        old_leaf = (self.bridge / 'tls/cert.pem').read_bytes()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            pki.stage_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
            (self.pki / 'rotation-candidate/ca.key').unlink()
            self.assertEqual(pki.rotation_tick(*self.paths, mailbox, self.network,
                                               boot_id=str(uuid4()), now=100), 'candidate_discarded')
            self.assertFalse((self.pki / 'rotation-candidate').exists())
            self.assertFalse((self.bridge / '.rotation-leaf').exists())
            self.assertEqual((self.bridge / 'ca.pem').read_bytes(), old_ca)
            self.assertEqual((self.routing / 'ca.pem').read_bytes(), old_ca)
            self.assertEqual((self.bridge / 'tls/cert.pem').read_bytes(), old_leaf)

    def test_background_preserves_unexpected_candidate_after_rollback(self):
        self.run_setup()
        stage.write(self.state / 'owner-id', b'a' * 32, 0o600)
        pin = base64.urlsafe_b64encode(b'x' * 32).rstrip(b'=') + b'\n'
        stage.write(self.pki / 'installation/ha-identity.pub', pin, 0o600)
        mailbox = self.root / 'exchange'
        mailbox.mkdir(mode=0o700)
        pki.initialize_rotation_exchange(mailbox)
        old_ca = (self.bridge / 'ca.pem').read_bytes()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            candidate = self.pki / 'rotation-candidate'
            (candidate / 'ca.key').unlink()
            (candidate / 'unexpected').write_text('preserve')
            with self.assertRaises(ValueError):
                pki.rotation_tick(*self.paths, mailbox, self.network, boot_id=str(uuid4()), now=100)
            self.assertEqual((candidate / 'unexpected').read_text(), 'preserve')
            self.assertEqual((self.bridge / 'ca.pem').read_bytes(), old_ca)
            self.assertEqual((self.routing / 'ca.pem').read_bytes(), old_ca)

    def test_background_rotation_starts_when_due_and_waits_for_offline_clients(self):
        self.run_setup()
        stage.write(self.state / 'owner-id', b'a' * 32, 0o600)
        pin = base64.urlsafe_b64encode(b'x' * 32).rstrip(b'=') + b'\n'
        stage.write(self.pki / 'installation/ha-identity.pub', pin, 0o600)
        mailbox = self.root / 'exchange'
        mailbox.mkdir(mode=0o700)
        pki.initialize_rotation_exchange(mailbox)
        old_leaf = (self.bridge / 'tls/cert.pem').read_bytes()
        old_ca = (self.pki / 'installation/ca.pem').read_bytes()
        boot, now = str(uuid4()), 1_000_000_000
        with pki.locked(self.pki):
            self.assertEqual(pki.rotation_tick(*self.paths, mailbox, self.network,
                                               boot_id=boot, now=now), 'idle')
            self.assertFalse((self.pki / 'rotation-candidate').exists())
            original = certs.valid_for

            def nearing_expiry(path, seconds):
                if path == self.pki / 'installation/ca.pem' and seconds == 400 * certs.DAY:
                    return False
                return original(path, seconds)

            with patch.object(certs, 'valid_for', side_effect=nearing_expiry):
                self.assertEqual(pki.rotation_tick(*self.paths, mailbox, self.network,
                                                   boot_id=boot, now=now + 1), 'awaiting_controller')
                self.assertEqual(pki.rotation_tick(*self.paths, mailbox, self.network,
                                                   boot_id=boot, now=now + 2), 'awaiting_controller')
            self.assertEqual((self.bridge / 'tls/cert.pem').read_bytes(), old_leaf)
            self.assertTrue((self.bridge / 'ca.pem').read_bytes().startswith(old_ca))
            self.assertFalse((self.pki / 'rotation-candidate/switch.json').exists())
            self.assertFalse((self.pki / 'retirement.json').exists())

    def test_background_tick_recovers_switch_and_rollback_without_restart(self):
        for transition in ('switch', 'rollback'):
            with self.subTest(transition=transition), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                paths = [root / name for name in ('pki', 'bridge', 'routing', 'state')]
                for path in paths:
                    path.mkdir()
                pki.reconcile(*paths, self.network, 'Synthetic display')
                authority, bridge, routing, state = paths
                stage.write(state / 'owner-id', b'a' * 32, 0o600)
                pin = base64.urlsafe_b64encode(b'x' * 32).rstrip(b'=') + b'\n'
                stage.write(authority / 'installation/ha-identity.pub', pin, 0o600)
                mailbox = root / 'exchange'
                mailbox.mkdir(mode=0o700)
                pki.initialize_rotation_exchange(mailbox)
                original_leaf = (bridge / 'tls/cert.pem').read_bytes()
                original_ca = (bridge / 'ca.pem').read_bytes()
                with pki.locked(authority):
                    pki.prepare_rotation(authority, bridge, routing, self.network)
                    pki.install_rotation_overlap(authority, bridge, routing, self.network)
                    if transition == 'switch':
                        with patch.object(certs, 'exchange', side_effect=OSError('interrupted')), \
                                self.assertRaises(OSError):
                            pki.switch_rotation_leaf(authority, bridge, routing, self.network)
                        result = pki.rotation_tick(*paths, mailbox, self.network, boot_id=str(uuid4()), now=100)
                        self.assertEqual(result, 'awaiting_controller')
                        self.assertNotEqual((bridge / 'tls/cert.pem').read_bytes(), original_leaf)
                    else:
                        original = pki._replace_overlap

                        def interrupt(*args):
                            original(*args)
                            raise OSError('interrupted')

                        with patch.object(pki, '_replace_overlap', side_effect=interrupt), \
                                self.assertRaises(OSError):
                            pki.abort_rotation_overlap(authority, bridge, routing, self.network)
                        result = pki.rotation_tick(*paths, mailbox, self.network, boot_id=str(uuid4()), now=100)
                        self.assertEqual(result, 'rollback_completed')
                        self.assertEqual((bridge / 'ca.pem').read_bytes(), original_ca)
                        self.assertEqual((routing / 'ca.pem').read_bytes(), original_ca)

    def test_retirement_recovers_after_interrupted_promotion(self):
        for failure in ('exchange', 'trust', 'second_trust', 'cleanup', 'previous_cleanup',
                        'partial_ca.pem', 'partial_identity.json', 'partial_ha-identity.pub'):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                paths = [root / name for name in ('pki', 'bridge', 'routing', 'state')]
                for path in paths:
                    path.mkdir()
                pki.reconcile(*paths, self.network, 'Synthetic display')
                authority, bridge, routing, state = paths
                stage.write(authority / 'installation/ha-identity.pub', b'a' * 43 + b'\n', 0o600)
                with pki.locked(authority):
                    pki.prepare_rotation(authority, bridge, routing, self.network)
                    pki.install_rotation_overlap(authority, bridge, routing, self.network)
                    pki.switch_rotation_leaf(authority, bridge, routing, self.network)
                    new_ca = (authority / 'rotation-candidate/ca.pem').read_bytes()
                    record = pki.prepare_rotation_retirement(authority, bridge, routing, self.network)
                    pki.atomic_file(authority / 'retirement.json', pki.json_bytes(record), 0o600)
                    if failure == 'exchange':
                        original = certs.exchange

                        def interrupt(*args):
                            original(*args)
                            raise OSError('simulated crash after exchange')

                        target = patch.object(certs, 'exchange', side_effect=interrupt)
                    elif failure in ('trust', 'second_trust'):
                        original = pki._replace_overlap
                        calls = [0]

                        def interrupt(*args):
                            original(*args)
                            calls[0] += 1
                            if calls[0] == (1 if failure == 'trust' else 2):
                                raise OSError('simulated crash after trust publication')

                        target = patch.object(pki, '_replace_overlap', side_effect=interrupt)
                    elif failure.startswith('partial_'):
                        original = pki.shutil.rmtree

                        def interrupt(path):
                            if path.name == 'retirement-cleanup':
                                (path / failure.removeprefix('partial_')).unlink()
                                raise OSError('simulated crash during old authority cleanup')
                            return original(path)

                        target = patch.object(pki.shutil, 'rmtree', side_effect=interrupt)
                    else:
                        original = pki.remove_pending

                        def interrupt(path):
                            original(path)
                            if path.name == ('rotation-candidate' if failure == 'cleanup' else 'retirement-cleanup'):
                                raise OSError('simulated crash during cleanup')

                        target = patch.object(pki, 'remove_pending', side_effect=interrupt)
                    with target, self.assertRaises(OSError):
                        pki.resume_rotation_retirement(authority, bridge, routing, self.network)
                pki.reconcile(*paths, self.network, 'Synthetic display')
                self.assertEqual((authority / 'installation/ca.pem').read_bytes(), new_ca)
                self.assertEqual((bridge / 'ca.pem').read_bytes(), new_ca)
                self.assertEqual((routing / 'ca.pem').read_bytes(), new_ca)
                self.assertFalse((authority / 'retirement.json').exists())
                self.assertFalse((authority / 'rotation-candidate').exists())
                self.assertFalse((authority / 'retirement-cleanup').exists())

    def test_interrupted_retirement_staging_is_retryable_and_abort_cleans_it(self):
        self.run_setup()
        authority = self.pki / 'installation'
        stage.write(authority / 'ha-identity.pub', b'a' * 43 + b'\n', 0o600)
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            pki.switch_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
            original = pki.atomic_file
            calls = [0]

            def interrupt(*args, **kwargs):
                original(*args, **kwargs)
                calls[0] += 1
                if calls[0] == 2:
                    raise OSError('simulated staging interruption')

            with patch.object(pki, 'atomic_file', side_effect=interrupt), self.assertRaises(OSError):
                pki.prepare_rotation_retirement(self.pki, self.bridge, self.routing, self.network)
            self.assertFalse((self.pki / 'retirement.json').exists())
            record = pki.prepare_rotation_retirement(self.pki, self.bridge, self.routing, self.network)
            self.assertEqual(record['version'], 1)
            pki.abort_rotation_leaf_switch(self.pki, self.bridge, self.routing, self.network)
            self.assertFalse((self.pki / 'retirement-next').exists())

    def test_controller_proof_is_fresh_bound_and_not_ha_adoption(self):
        self.run_setup()
        stage.write(self.state / 'owner-id', b'a' * 32, 0o600)
        boot = str(uuid4())
        now = 1_000_000_000
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            request = pki.issue_rotation_challenge(*self.paths, self.network, boot_id=boot, now=now)
            self.assertEqual(request, pki.issue_rotation_challenge(
                *self.paths, self.network, boot_id=boot, now=now + 1))
            with self.assertRaises((ValueError, FileNotFoundError)):
                pki.issue_rotation_challenge(*self.paths, self.network, boot_id=boot,
                                             now=now + 1, after_switch=True)
            with self.assertRaises(FileNotFoundError):
                pki.verify_rotation_controller(*self.paths, self.network, boot_id=boot, now=now + 1)
        ca_bundle = (self.routing / 'ca.pem').read_bytes()
        context = flightwall_trust.combined_context(ca_bundle)
        leaf_der = stage.openssl('x509', '-in', self.bridge / 'tls/cert.pem', '-outform', 'DER')
        epoch = str(uuid4())
        status = {'id': request['display_id'], 'epoch': epoch,
                  'tls': {'reload_ok': True, 'trusted_ca_sha256': request['roots'],
                          'active_ca_sha256': request['active_ca_sha256']}}
        with patch.object(attestation, 'ROOT_UID', pki.ROOT_UID):
            reporter = attestation.RotationAttestor(self.state, request['display_id'], boot_id=boot,
                                                    clock=lambda: now + 1_000_000_000)
            reporter.observe(status, context, leaf_der)
            with pki.locked(self.pki):
                evidence = pki.verify_rotation_controller(*self.paths, self.network, boot_id=boot,
                                                          now=now + 1_000_000_001)
                self.assertEqual(evidence['nonce'], request['nonce'])
                self.assertEqual(evidence['bridge_epoch'], epoch)
                pending_ca = self.pki / '.rotation-candidate-pending'
                pending_leaf = self.bridge / '.rotation-leaf-pending'
                for pending in (pending_ca, pending_leaf):
                    pending.mkdir(mode=0o700)
                    (pending / 'sentinel').write_text('preserve')
                before_verification = self.snapshot()
                pki.verify_rotation_controller(*self.paths, self.network, boot_id=boot,
                                               now=now + 1_000_000_001)
                self.assertEqual(before_verification, self.snapshot())
                for pending in (pending_ca, pending_leaf):
                    pki.remove_pending(pending)
                with self.assertRaises(ValueError):
                    pki.verify_rotation_controller(*self.paths, self.network, boot_id=str(uuid4()),
                                                   now=now + 1_000_000_001)
                receipt_path = self.state / pki.ROTATION_RECEIPT
                original_receipt = receipt_path.read_bytes()
                for change in ({'version': True}, {'bridge_epoch': 'invalid'},
                               {'issued_monotonic_ns': now + 2_000_000_000},
                               {'roots': list(reversed(request['roots']))}, {'unexpected': True}):
                    malformed = json.loads(original_receipt)
                    malformed.update(change)
                    receipt_path.write_text(json.dumps(malformed))
                    with self.subTest(change=change), self.assertRaises(ValueError):
                        pki.verify_rotation_controller(*self.paths, self.network, boot_id=boot,
                                                       now=now + 1_000_000_001)
                receipt_path.write_bytes(original_receipt)
                with self.assertRaises(ValueError):
                    pki.verify_rotation_controller(*self.paths, self.network, boot_id=boot,
                                                   now=now + 17_000_000_000)
                replacement = pki.issue_rotation_challenge(*self.paths, self.network, boot_id=boot,
                                                           now=now + 17_000_000_000)
                self.assertNotEqual(replacement['nonce'], request['nonce'])
                with self.assertRaises(ValueError):
                    pki.verify_rotation_controller(*self.paths, self.network, boot_id=boot,
                                                   now=now + 17_000_000_001)
            reporter.clock = lambda: now + 18_000_000_000
            reporter.observe(status, context, leaf_der)
            with pki.locked(self.pki):
                self.assertEqual(pki.verify_rotation_controller(
                    *self.paths, self.network, boot_id=boot, now=now + 18_000_000_001)['nonce'],
                    replacement['nonce'])
                candidate_ca = pki._certificate_sha256(self.pki / 'rotation-candidate/ca.pem')
                # A fresh controller proof by itself cannot authorize the switch.
                with self.assertRaises(ValueError):
                    pki.acknowledged_rotation_switch(*self.paths, self.network, {},
                                                     boot_id=boot, now=now + 18_000_000_001)
                self.assertFalse((self.pki / 'rotation-candidate/switch.json').exists())
                # The remaining assertions exercise the leaf primitive and
                # independent post-switch controller observation.
                used = self.pki / 'rotation-candidate' / ('used-controller-' + replacement['nonce'] + '.json')
                pki.atomic_file(used, pki.json_bytes({'nonce': replacement['nonce']}), 0o600)
                pki.switch_rotation_leaf(self.pki, self.bridge, self.routing, self.network)
                self.assertEqual((self.bridge / 'tls/cert.pem').read_bytes(),
                                 (self.pki / 'rotation-candidate/cert.pem').read_bytes())
                post = pki.issue_rotation_challenge(*self.paths, self.network, boot_id=boot,
                                                     now=now + 20_000_000_000,
                                                     after_switch=True)
                self.assertNotEqual(post['nonce'], replacement['nonce'])
                self.assertEqual(post['active_ca_sha256'], candidate_ca)
                with self.assertRaises(ValueError):
                    pki.verify_rotation_controller(*self.paths, self.network, boot_id=boot,
                                                   now=now + 20_000_000_001,
                                                   after_switch=True)
            reporter.clock = lambda: now + 21_000_000_000
            status['tls']['active_ca_sha256'] = candidate_ca
            replacement_der = stage.openssl('x509', '-in', self.bridge / 'tls/cert.pem', '-outform', 'DER')
            reporter.observe(status, context, replacement_der)
            with pki.locked(self.pki):
                self.assertEqual(pki.verify_rotation_controller(
                    *self.paths, self.network, boot_id=boot, now=now + 21_000_000_001,
                    after_switch=True)['nonce'], post['nonce'])
                pki.abort_rotation_leaf_switch(self.pki, self.bridge, self.routing, self.network)
                pki.discard_aborted_rotation(self.pki, self.bridge, self.routing, self.network)
                self.assertFalse((self.pki / 'rotation-candidate').exists())
                self.assertFalse((self.bridge / '.rotation-leaf').exists())

    def test_controller_challenge_preflight_does_not_stage_on_missing_owner(self):
        self.run_setup()
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            before = self.snapshot()
            with self.assertRaises(FileNotFoundError):
                pki.issue_rotation_challenge(*self.paths, self.network, boot_id=str(uuid4()), now=100)
            self.assertEqual(before, self.snapshot())
            self.assertFalse((self.bridge / '.rotation-leaf').exists())
            stage.write(self.state / 'owner-id', b'a' * 32, 0o600)
            before = self.snapshot()
            with self.assertRaises(ValueError):
                pki.issue_rotation_challenge(*self.paths, self.network, boot_id=str(uuid4()), now=-1)
            self.assertEqual(before, self.snapshot())
            self.assertFalse((self.bridge / '.rotation-leaf').exists())

    def test_consumed_ha_challenge_is_replaced_and_invalid_marker_rejected(self):
        self.run_setup()
        stage.write(self.state / 'owner-id', b'a' * 32, 0o600)
        boot, now = str(uuid4()), 1_000_000_000
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            first = pki.issue_rotation_challenge(*self.paths, self.network, boot_id=boot, now=now)
            marker = self.pki / 'rotation-candidate' / ('used-ha-' + first['nonce'] + '.json')
            pki.atomic_file(marker, pki.json_bytes({'nonce': 'incorrect'}), 0o600)
            with self.assertRaises(ValueError):
                pki.issue_rotation_challenge(*self.paths, self.network, boot_id=boot, now=now + 1)
            marker.unlink()
            pki.atomic_file(marker, pki.json_bytes({'nonce': first['nonce']}), 0o600)
            second = pki.issue_rotation_challenge(*self.paths, self.network, boot_id=boot, now=now + 1)
            self.assertNotEqual(first['nonce'], second['nonce'])
            self.assertEqual(first['active_ca_sha256'], second['active_ca_sha256'])
            self.assertEqual(first['leaf_sha256'], second['leaf_sha256'])

    def test_stale_challenge_can_be_replaced_after_leaf_renewal(self):
        self.run_setup()
        stage.write(self.state / 'owner-id', b'a' * 32, 0o600)
        boot = str(uuid4())
        now = 1_000_000_000
        with pki.locked(self.pki):
            pki.prepare_rotation(self.pki, self.bridge, self.routing, self.network)
            pki.install_rotation_overlap(self.pki, self.bridge, self.routing, self.network)
            first = pki.issue_rotation_challenge(*self.paths, self.network, boot_id=boot, now=now)
        self.run_setup(force=True)
        with pki.locked(self.pki):
            with self.assertRaises(ValueError):
                pki.issue_rotation_challenge(*self.paths, self.network, boot_id=boot, now=now + 1)
            second = pki.issue_rotation_challenge(*self.paths, self.network, boot_id=boot,
                                                  now=first['expires_monotonic_ns'] + 1)
        self.assertNotEqual(first['nonce'], second['nonce'])
        self.assertNotEqual(first['leaf_sha256'], second['leaf_sha256'])

    def test_controller_challenge_recovers_around_atomic_publication(self):
        for after_replace in (False, True):
            with self.subTest(after_replace=after_replace), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                paths = [root / name for name in ('pki', 'bridge', 'routing', 'state')]
                for path in paths:
                    path.mkdir()
                pki.reconcile(*paths, self.network, 'Synthetic display')
                stage.write(paths[3] / 'owner-id', b'a' * 32, 0o600)
                boot = str(uuid4())
                with pki.locked(paths[0]):
                    pki.prepare_rotation(paths[0], paths[1], paths[2], self.network)
                    pki.install_rotation_overlap(paths[0], paths[1], paths[2], self.network)
                original = os.replace

                def interrupted(source, target):
                    if Path(target).name == pki.ROTATION_CHALLENGE:
                        if after_replace:
                            original(source, target)
                        raise OSError('interrupted challenge publication')
                    return original(source, target)

                with patch.object(os, 'replace', side_effect=interrupted):
                    with pki.locked(paths[0]), self.assertRaises(OSError):
                        pki.issue_rotation_challenge(*paths, self.network, boot_id=boot, now=100)
                existing = paths[3] / pki.ROTATION_CHALLENGE
                published = json.loads(existing.read_text()) if existing.exists() else None
                with pki.locked(paths[0]):
                    request = pki.issue_rotation_challenge(*paths, self.network, boot_id=boot, now=101)
                if published is not None:
                    self.assertEqual(request, published)
                self.assertEqual(json.loads(existing.read_text()), request)
                self.assertFalse((paths[3] / ('.' + pki.ROTATION_CHALLENGE + '.pending')).exists())

