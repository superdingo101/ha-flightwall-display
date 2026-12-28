"""Offline maintenance regressions using synthetic roots and real OpenSSL."""
from contextlib import ExitStack, redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import uuid

import certificates as certs
import stage


class CertificateTests(unittest.TestCase):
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
        self.compose = Path(stage.__file__).with_name('compose.yaml').read_bytes()
        if not real_root:
            # Real root ownership and ancestor checks run in the sudo CI
            # pass. Exercise file modes, crypto, and actual renameat2 here.
            self.stack.enter_context(patch.object(certs, 'ROOT_UID', os.geteuid()))
            self.stack.enter_context(patch.object(certs, 'BRIDGE_UID', os.geteuid()))
            self.stack.enter_context(patch.object(certs, 'safe_path'))
        self.stack.enter_context(patch.object(certs, 'offline_preflight'))
        self.stack.enter_context(patch.object(certs, 'no_container_mounts'))
        self.output = self.stack.enter_context(redirect_stdout(io.StringIO()))
        self.stack.enter_context(redirect_stderr(io.StringIO()))
        stage.stage(self.root, self.network, self.identity, 'v0.1.0-rc.1', self.compose,
                    chown=os.chown if real_root else lambda *_: None)

    def snapshot(self, path=None):
        return certs.read_snapshot(path or self.root, self.root)[0]

    def run_maintenance(self, action, **kw):
        return certs.maintain(self.root, action, **kw)

    def verify_trust(self, ca, expect):
        result = subprocess.run(['/usr/bin/openssl', 'verify', '-purpose', 'sslserver',
                                 '-verify_ip', self.network['control'], '-CAfile', str(ca),
                                 str(certs.cert_path(self.root))], capture_output=True)
        self.assertEqual(result.returncode == 0, expect)

    def handshake(self, trusted_ca):
        """Actual verified TLS session, no network or vendor data."""
        server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(certs.cert_path(self.root), self.root / 'bridge/tls/key.pem')
        client = ssl.create_default_context(cafile=str(trusted_ca))
        # SSLObject/MemoryBIO executes the real TLS handshake and
        # certificate/hostname verification without even a loopback listener.
        incoming_s, outgoing_s = ssl.MemoryBIO(), ssl.MemoryBIO()
        incoming_c, outgoing_c = ssl.MemoryBIO(), ssl.MemoryBIO()
        server_conn = server.wrap_bio(incoming_s, outgoing_s, server_side=True)
        client_conn = client.wrap_bio(incoming_c, outgoing_c, server_hostname=self.network['control'])
        pending = [client_conn, server_conn]
        for _ in range(20):
            for conn in pending[:]:
                try:
                    conn.do_handshake()
                except ssl.SSLWantReadError:
                    pass
                else:
                    pending.remove(conn)
            incoming_s.write(outgoing_c.read())
            incoming_c.write(outgoing_s.read())
            if not pending:
                break
        self.assertEqual(pending, [])
        server_conn.write(b'ok')
        incoming_c.write(outgoing_s.read())
        self.assertEqual(client_conn.read(2), b'ok')

    def test_status_and_early_renew_no_changes(self):
        before = self.snapshot()
        self.assertEqual(certs.status(self.root), 0)
        self.assertIn('CA rotation due: NO', self.output.getvalue())
        self.assertIn('Leaf renewal due: NO', self.output.getvalue())
        self.assertNotIn(self.identity[2], self.output.getvalue())
        self.assertIsNone(self.run_maintenance('renew'))
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(list(self.base.iterdir()), [self.root])

    def test_renewal_preserves_ca_and_enrollment_real_tls_and_rollback(self):
        stage.write(self.root / 'state/owner-id', b'a' * 32, 0o600)
        old = self.snapshot()
        backup = self.run_maintenance('renew', force=True)
        new = self.snapshot()
        self.assertEqual(self.snapshot(backup), old)
        self.assertEqual({k: v for k, v in new.items() if k not in
                          {'bridge/tls/cert.pem', 'bridge/tls/key.pem'}},
                         {k: v for k, v in old.items() if k not in
                          {'bridge/tls/cert.pem', 'bridge/tls/key.pem'}})
        self.assertNotEqual(old['bridge/tls/key.pem'], new['bridge/tls/key.pem'])
        self.assertNotEqual(old['bridge/tls/cert.pem'], new['bridge/tls/cert.pem'])
        self.verify_trust(backup / 'pki/ca.pem', True)
        self.handshake(backup / 'pki/ca.pem')
        recovery = self.run_maintenance('rollback', source=backup)
        self.assertEqual(self.snapshot(), old)
        self.assertEqual(self.snapshot(recovery), new)

    def test_rotation_approval_new_trust_and_tls_only_recovery(self):
        old = self.snapshot()
        with self.assertRaisesRegex(ValueError, 'explicit'):
            self.run_maintenance('rotate-ca')
        self.assertEqual(self.snapshot(), old)
        backup = self.run_maintenance('rotate-ca', confirm_ca=True)
        new = self.snapshot()
        self.assertNotEqual(new['pki/ca.pem'], old['pki/ca.pem'])
        self.assertNotEqual(new['pki/ca.key'], old['pki/ca.key'])
        self.assertEqual(new['pki/ca.pem'], new['routing/ca.pem'])
        self.verify_trust(backup / 'pki/ca.pem', False)
        self.handshake(self.root / 'routing/ca.pem')
        with self.assertRaisesRegex(ValueError, 'explicit'):
            self.run_maintenance('rollback', source=backup)
        # Simulate a later valid owner identity and image version.
        stage.write(self.root / 'state/owner-id', b'b' * 32, 0o600)
        (self.root / '.env').write_bytes(new['.env'].replace(b'rc.1', b'rc.2'))
        self.run_maintenance('rollback', source=backup, confirm_ca=True)
        restored = self.snapshot()
        self.assertEqual({k: restored[k] for k in certs.TLS}, {k: old[k] for k in certs.TLS})
        self.assertEqual(restored['state/owner-id'], b'b' * 32)
        self.assertIn(b'rc.2', restored['.env'])
        self.verify_trust(backup / 'pki/ca.pem', True)

    def test_actual_short_ca_blocks_renewal_and_does_not_change_files(self):
        # Replace only the synthetic CA certificate with a short-validity
        # self-signed cert for its existing key and subject; the leaf still
        # chains to that signing key. No mocked lifetime determination.
        ca = self.root / 'pki/ca.pem'
        ca.chmod(0o600)
        stage.openssl('req', '-x509', '-new', '-key', self.root / 'pki/ca.key',
                      '-sha256', '-days', '2', '-subj', '/CN=FlightWall Local CA',
                      '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
                      '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-out', ca)
        ca.chmod(0o444)
        for name in ('routing/ca.pem', 'bridge/ca.pem'):
            copied_ca = self.root / name
            copied_ca.chmod(0o600)
            copied_ca.write_bytes(ca.read_bytes())
            copied_ca.chmod(0o444)
        before = self.snapshot()
        self.assertEqual(certs.status(self.root), 0)
        self.assertIn('CA rotation due: YES', self.output.getvalue())
        with self.assertRaisesRegex(ValueError, 'CA rotation required'):
            self.run_maintenance('renew', force=True)
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(list(self.base.iterdir()), [self.root])
        self.run_maintenance('rotate-ca', confirm_ca=True)
        self.assertTrue(certs.valid_for(certs.ca_path(self.root), 366 * certs.DAY))

    def test_actual_expired_leaf_can_be_renewed_but_not_restored(self):
        # openssl ca supports explicit historical validity on both
        # supported OpenSSL versions, unlike x509 -days 0 boundary timing.
        pki = self.root / 'pki'
        with tempfile.TemporaryDirectory(dir=self.base) as tmp:
            scratch = Path(tmp)
            csr = scratch / 'server.csr'
            stage.openssl('req', '-new', '-key', self.root / 'bridge/tls/key.pem',
                          '-subj', '/CN=FlightWall Local Bridge', '-out', csr)
            (scratch / 'index').touch()
            (scratch / 'serial').write_text('01\n')
            cfg = scratch / 'ca.cnf'
            cfg.write_text(f"""[ca]
default_ca=local
[local]
database={scratch / 'index'}
new_certs_dir={scratch}
serial={scratch / 'serial'}
certificate={pki / 'ca.pem'}
private_key={pki / 'ca.key'}
default_md=sha256
policy=given
x509_extensions=leaf
[given]
commonName=supplied
[leaf]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:{self.network['control']}
""")
            path = certs.cert_path(self.root)
            path.chmod(0o600)
            stage.openssl('ca', '-batch', '-config', cfg, '-in', csr, '-out', path,
                          '-notext', '-startdate', '20000101000000Z', '-enddate', '20010101000000Z')
            path.chmod(0o444)
        self.assertEqual(certs.status(self.root), 1)
        backup = self.run_maintenance('renew')
        self.assertEqual(certs.status(self.root), 0)
        with self.assertRaises(subprocess.CalledProcessError):
            self.run_maintenance('rollback', source=backup)
        self.verify_trust(backup / 'pki/ca.pem', True)

    def test_rejects_mismatched_tokens_symlink_hardlink_permissions_extra_file(self):
        cases = ('tokens', 'symlink', 'hardlink', 'mode', 'extra')
        for case in cases:
            with self.subTest(case=case):
                path = self.root / 'routing/token'
                original = path.read_bytes()
                alias = self.base / 'alias'
                if case == 'tokens':
                    path.write_text('B' * 43 + '\n')
                elif case == 'symlink':
                    path.rename(alias)
                    path.symlink_to(alias)
                elif case == 'hardlink':
                    os.link(path, alias)
                elif case == 'mode':
                    path.chmod(0o644)
                else:
                    alias = self.root / 'unexpected'
                    alias.touch()
                try:
                    with self.assertRaises(ValueError):
                        self.run_maintenance('renew', force=True)
                    certs.offline_preflight.assert_not_called()
                finally:
                    if case == 'symlink':
                        path.unlink()
                        alias.rename(path)
                    elif case in ('hardlink', 'extra'):
                        alias.unlink()
                    elif case == 'mode':
                        path.chmod(0o600)
                    else:
                        path.write_bytes(original)

    def test_rejects_mismatched_key_and_wrong_backup(self):
        old = self.snapshot()
        backup = self.run_maintenance('renew', force=True)
        current = self.snapshot()
        key = self.root / 'bridge/tls/key.pem'
        key.write_bytes(old['bridge/tls/key.pem'])
        with self.assertRaisesRegex(ValueError, 'mismatch'):
            self.run_maintenance('renew', force=True)
        key.write_bytes(current['bridge/tls/key.pem'])
        with self.assertRaisesRegex(ValueError, 'sibling'):
            self.run_maintenance('rollback', source=self.root)
        original_token = (backup / 'bridge/token').read_bytes()
        (backup / 'bridge/token').write_bytes(b'B' * 43 + b'\n')
        (backup / 'routing/token').write_bytes(b'B' * 43 + b'\n')
        with self.assertRaisesRegex(ValueError, 'scope'):
            self.run_maintenance('rollback', source=backup)
        self.assertEqual(self.snapshot(), current)
        self.assertNotEqual(original_token, (backup / 'bridge/token').read_bytes())

    def test_preflight_failure_and_generation_failure_keep_original(self):
        old = self.snapshot()
        with patch.object(certs, 'offline_preflight', side_effect=ValueError('not offline')):
            with self.assertRaisesRegex(ValueError, 'not offline'):
                self.run_maintenance('renew', force=True)
        with patch.object(stage, 'generate_leaf', side_effect=OSError('failed generation')):
            with self.assertRaises(OSError):
                self.run_maintenance('renew', force=True)
        self.assertEqual(self.snapshot(), old)
        self.assertEqual(list(self.base.iterdir()), [self.root])

    def test_exchange_failure_keeps_both_and_late_preflight_is_required(self):
        old = self.snapshot()
        with patch.object(certs, 'offline_preflight', side_effect=[None, ValueError('changed')]):
            with self.assertRaisesRegex(ValueError, 'changed'):
                self.run_maintenance('renew', force=True)
        self.assertEqual(list(self.base.iterdir()), [self.root])
        with patch.object(certs, 'exchange', side_effect=OSError('rename failed')):
            with self.assertRaises(OSError):
                self.run_maintenance('renew', force=True)
        self.assertEqual(self.snapshot(), old)
        candidates = [p for p in self.base.iterdir() if p != self.root]
        self.assertEqual(len(candidates), 1)
        self.assertNotEqual(self.snapshot(candidates[0])['bridge/tls/key.pem'], old['bridge/tls/key.pem'])

    def test_post_exchange_failure_keeps_previous_generation(self):
        old = self.snapshot()
        real = certs.fsync_directory
        calls = []
        def sync(path):
            if path == self.root.parent:
                calls.append(path)
                if len(calls) == 2:
                    raise OSError('synthetic post-exchange failure')
            real(path)
        with patch.object(certs, 'fsync_directory', side_effect=sync):
            with self.assertRaises(OSError):
                self.run_maintenance('renew', force=True)
        candidates = [p for p in self.base.iterdir() if p != self.root]
        self.assertEqual(len(candidates), 1)
        self.assertEqual(self.snapshot(candidates[0]), old)
        self.assertNotEqual(self.snapshot()['bridge/tls/key.pem'], old['bridge/tls/key.pem'])
        self.assertEqual(certs.status(self.root), 0)


class BoundaryTests(unittest.TestCase):
    def test_maintenance_lock_refuses_other_controller(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.bind(certs.GUARD)
            with self.assertRaises(OSError):
                with certs.maintenance_guard():
                    self.fail('guard acquired despite an existing controller')

    def test_path_and_nested_mount_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'target'
            root.mkdir()
            link = Path(tmp) / 'alias'
            link.symlink_to(root)
            with self.assertRaisesRegex(ValueError, 'unsafe maintenance path'):
                certs.safe_path(link)
            with self.assertRaisesRegex(ValueError, 'unsafe maintenance ancestors'):
                certs.safe_path(root)
            with patch.object(Path, 'read_text', return_value=f'1 2 0:2 / {root}/bridge rw - ext4 x rw\n'):
                with self.assertRaisesRegex(ValueError, 'contains a mount'):
                    certs.check_mounts(root)

    def test_preflight_rejects_other_container_bound_tree(self):
        root = Path('/var/lib/flightwall-display')
        network = {}
        cid = 'a' * 64
        for source in (str(root), str(root / 'bridge'), str(root.parent)):
            with self.subTest(source=source), patch.object(certs, 'check_mounts'), \
                 patch.object(stage, 'preflight') as baseline, \
                 patch.object(stage, 'command', side_effect=[cid.encode(), ('[{"Source":"' + source + '"}]').encode()]):
                with self.assertRaisesRegex(ValueError, 'another container'):
                    certs.offline_preflight(root, network)
                baseline.assert_called_once_with(network)
        with patch.object(certs, 'check_mounts'), patch.object(stage, 'preflight'), \
             patch.object(stage, 'command', side_effect=[cid.encode(), b'[{"Source":"/opt/other"}]']):
            certs.offline_preflight(root, network)


if __name__ == '__main__':
    unittest.main()
