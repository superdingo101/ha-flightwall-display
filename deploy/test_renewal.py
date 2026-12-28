"""Online renewal transactions: real files and PKI, synthetic local API probes."""
from contextlib import ExitStack, redirect_stdout
import io
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import patch
import uuid

import certificates as certs
import renewal
import install_renewal
import stage


class StagedFixture:

    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        real_root = os.geteuid() == 0
        self.base = Path(self.stack.enter_context(tempfile.TemporaryDirectory(
            dir='/root' if real_root else None)))
        self.root = self.base / 'companion'
        self.network = stage.network_settings('test0', '10.99.0.42', '10.99.0.1',
                                              '192.168.56.10', 18080, 18081)
        self.identity = (str(uuid.uuid4()), 'Synthetic display', 'A' * 43)
        self.output = self.stack.enter_context(redirect_stdout(io.StringIO()))
        if not real_root:
            self.stack.enter_context(patch.object(certs, 'ROOT_UID', os.getuid()))
            self.stack.enter_context(patch.object(certs, 'BRIDGE_UID', os.getuid()))
            self.stack.enter_context(patch.object(certs, 'safe_path'))
        stage.stage(self.root, self.network, self.identity, 'v0.1.0-rc.1',
                    Path(stage.__file__).with_name('compose.yaml').read_bytes(),
                    chown=os.chown if real_root else lambda *_: None)
        self.epoch = str(uuid.uuid4())
        self.probe = self.stack.enter_context(patch.object(renewal, 'wait_probe',
                                                          side_effect=self.check_probe))
        self.pending = self.root.with_name(self.root.name + renewal.PENDING_SUFFIX)

    def check_probe(self, root, network, data, expected, epoch=None):
        self.assertEqual(root, self.root)
        self.assertEqual(network, self.network)
        self.assertEqual(data['bridge/token'], (self.identity[2] + '\n').encode())
        self.assertIn(epoch, (None, self.epoch))
        self.assertEqual(expected, renewal.fingerprint(certs.cert_path(root)))
        return self.epoch

    def snapshot(self):
        return certs.read_snapshot(self.root, self.root)[0]


class RenewalTests(StagedFixture, unittest.TestCase):
    def test_not_due_has_no_network_or_change(self):
        before = self.snapshot()
        renewal.renew(self.root)
        self.assertEqual(self.snapshot(), before)
        self.probe.assert_not_called()
        self.assertFalse(self.pending.exists())

    def test_online_renew_preserves_mounts_and_all_nonleaf_material(self):
        before = self.snapshot()
        dirs = [self.root, self.root / 'bridge', self.root / 'routing', self.root / 'state']
        inodes = [p.stat().st_ino for p in dirs]
        renewal.renew(self.root, force=True)
        after = self.snapshot()
        self.assertEqual([p.stat().st_ino for p in dirs], inodes)
        changed = {k for k in before if before[k] != after[k]}
        self.assertEqual(changed, {'bridge/tls/key.pem', 'bridge/tls/cert.pem'})
        self.assertEqual(self.probe.call_count, 3)
        self.assertFalse(self.pending.exists())

    def test_stopped_service_never_changes_files(self):
        before = self.snapshot()
        self.probe.side_effect = ValueError('stopped')
        with self.assertRaises(ValueError):
            renewal.renew(self.root, force=True)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.pending.exists())

    def test_failed_live_verification_rolls_back_then_verifies_previous(self):
        before = self.snapshot()
        old = renewal.fingerprint(certs.cert_path(self.root))
        def check(root, network, data, expected, epoch=None):
            if expected != old:
                raise ValueError('synthetic new generation failure')
            return self.check_probe(root, network, data, expected, epoch)
        self.probe.side_effect = check
        with self.assertRaises(ValueError):
            renewal.renew(self.root, force=True)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.probe.call_count, 4)
        self.assertFalse(self.pending.exists())

    def test_interrupted_generation_verified_and_removed(self):
        self.pending.mkdir(mode=0o700)
        (self.pending / 'tls').mkdir(mode=0o755)
        stage.generate_leaf(self.root / 'pki', self.pending / 'tls', self.network['control'],
                            work=self.pending)
        os.chown(self.pending / 'tls/key.pem', certs.BRIDGE_UID, certs.BRIDGE_UID)
        renewal.sync_exchange(self.root, self.pending)
        after = self.snapshot()
        renewal.renew(self.root)
        self.assertEqual(self.snapshot(), after)
        self.assertFalse(self.pending.exists())

    def test_unknown_pending_contents_never_removed(self):
        self.pending.mkdir(mode=0o700)
        (self.pending / 'unexpected').touch()
        before = self.snapshot()
        with self.assertRaises(ValueError):
            renewal.renew(self.root, force=True)
        self.assertTrue((self.pending / 'unexpected').exists())
        self.assertEqual(self.snapshot(), before)


class LockTests(unittest.TestCase):
    def test_online_offline_share_certificate_lock(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.bind(certs.CERT_GUARD)
            with self.assertRaises(OSError):
                with certs.certificate_guard():
                    self.fail('concurrent certificate operation allowed')

class InstallTests(StagedFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.tools = self.base / 'lib' / 'flightwall-display'
        self.tools.parent.mkdir()
        self.units = self.base / 'systemd'
        self.units.mkdir()
        self.source = Path(stage.__file__).parent
        for module, name, value in (
            (renewal, 'ROOT', self.root), (install_renewal, 'TOOLS', self.tools),
            (install_renewal, 'UNITS', self.units),
            (install_renewal, 'ROOT_UID', os.geteuid()),
        ):
            self.stack.enter_context(patch.object(module, name, value))
        self.live = self.stack.enter_context(patch.object(renewal, 'probe', return_value=self.epoch))
        self.systemctl = self.stack.enter_context(patch.object(stage, 'command', side_effect=self.command))
        self.commands = []

    def command(self, *args, **kwargs):
        # Certificates are validated using actual OpenSSL. Only systemd
        # state transitions are mocked; no host services are touched.
        import subprocess
        if args[0] != '/usr/bin/systemctl':
            return subprocess.run(args, check=True, capture_output=True, **kwargs).stdout
        self.commands.append(args[1:])
        return b''

    def test_timer_install_requires_live_bridge_and_is_idempotent(self):
        self.live.side_effect = ValueError('no service')
        with self.assertRaises(ValueError):
            install_renewal.install(self.source)
        self.assertFalse(self.tools.exists())
        self.assertEqual(self.commands, [])
        self.live.side_effect = None
        install_renewal.install(self.source)
        self.assertEqual({p.name for p in self.tools.iterdir()}, set(install_renewal.FILES))
        self.assertEqual({p.name for p in self.units.iterdir()},
                         {install_renewal.SERVICE, install_renewal.TIMER})
        before = {p: (p.stat().st_ino, p.read_bytes()) for p in
                  [*self.tools.iterdir(), *self.units.iterdir()]}
        install_renewal.install(self.source)
        self.assertEqual(before, {p: (p.stat().st_ino, p.read_bytes()) for p in before})
        self.assertIn(('enable', '--now', install_renewal.TIMER), self.commands)
        self.assertNotIn(('start', install_renewal.SERVICE), self.commands)

    def test_existing_different_systemd_unit_never_overwritten(self):
        unit = self.units / install_renewal.TIMER
        unit.write_bytes(b'unrelated file')
        with self.assertRaises(ValueError):
            install_renewal.install(self.source)
        self.assertEqual(unit.read_bytes(), b'unrelated file')
        self.assertFalse(self.tools.exists())
        self.assertEqual(self.commands, [])
