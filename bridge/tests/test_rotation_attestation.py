"""Bound controller trust evidence to one local challenge and verified leaf."""
import hashlib
import json
import os
from pathlib import Path
import ssl
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'deploy'))
import stage
import flightwall_trust
from routing import attestation


class RotationAttestationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        root = Path(cls.tmp.name)
        cls.roots = []
        for index in range(2):
            directory = root / str(index)
            directory.mkdir()
            stage.generate_ca(directory)
            cls.roots.append((directory / 'ca.pem').read_text())
        cls.context = flightwall_trust.combined_context(''.join(cls.roots).encode())
        cls.hashes = sorted(hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
                            for pem in cls.roots)

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = Path(temp.name)
        self.state.chmod(0o700)
        self.owner = self.state / 'owner-id'
        self.owner.write_text('a' * 32)
        self.owner.chmod(0o600)
        uid = patch.object(attestation, 'ROOT_UID', os.getuid())
        uid.start()
        self.addCleanup(uid.stop)
        self.display = str(uuid4())
        self.boot = str(uuid4())
        self.epoch = str(uuid4())
        self.leaf = b'synthetic verified DER bytes'
        self.request = {'version': 1, 'nonce': 'f' * 64, 'display_id': self.display,
                        'boot_id': self.boot, 'owner_id': 'a' * 32, 'roots': self.hashes,
                        'leaf_sha256': hashlib.sha256(self.leaf).hexdigest(),
                        'active_ca_sha256': self.hashes[0], 'created_monotonic_ns': 100000,
                        'expires_monotonic_ns': 200000}
        self.status = {'id': self.display, 'epoch': self.epoch,
                       'tls': {'reload_ok': True, 'trusted_ca_sha256': self.hashes,
                               'active_ca_sha256': self.hashes[0]}}
        self.proof = attestation.RotationAttestor(self.state, self.display, boot_id=self.boot,
                                                 clock=lambda: 123456)

    def challenge(self, value):
        path = self.state / attestation.CHALLENGE
        path.write_text(json.dumps(value))
        path.chmod(0o600)

    def test_valid_proof_is_bound_and_not_rewritten_early(self):
        self.proof.observe(self.status, self.context, self.leaf)
        self.assertFalse((self.state / attestation.RECEIPT).exists())
        self.challenge(self.request)
        self.proof.observe(self.status, self.context, self.leaf)
        receipt_path = self.state / attestation.RECEIPT
        self.assertEqual(receipt_path.stat().st_mode & 0o777, 0o600)
        first = receipt_path.read_bytes()
        receipt = json.loads(first)
        self.assertEqual(receipt['nonce'], self.request['nonce'])
        self.assertEqual(receipt['roots'], self.hashes)
        self.assertEqual(receipt['leaf_sha256'], self.request['leaf_sha256'])
        self.assertEqual(receipt['bridge_epoch'], self.epoch)
        self.assertEqual(receipt['owner_id'], 'a' * 32)
        self.assertEqual(receipt['issued_monotonic_ns'], 123456)
        self.proof.observe(self.status, self.context, self.leaf)
        self.assertEqual(receipt_path.read_bytes(), first)

    def test_active_challenge_refreshes_only_after_a_new_verified_observation(self):
        self.request['expires_monotonic_ns'] = 30_000_100_000
        self.challenge(self.request)
        now = [123456]
        self.proof.clock = lambda: now[0]
        self.proof.observe(self.status, self.context, self.leaf)
        path = self.state / attestation.RECEIPT
        first = path.read_bytes()
        now[0] += attestation.REFRESH_NS
        self.proof.observe(self.status, self.context, b'wrong leaf')
        self.assertEqual(path.read_bytes(), first)
        self.proof.observe(self.status, self.context, self.leaf)
        self.assertEqual(json.loads(path.read_bytes())['issued_monotonic_ns'], now[0])

    def test_refuses_mismatched_handshake_or_status(self):
        self.challenge(self.request)
        for status, peer in ((self.status, b'wrong'),
                             ({**self.status, 'id': str(uuid4())}, self.leaf),
                             ({**self.status, 'epoch': 'invalid'}, self.leaf),
                             ({**self.status, 'tls': {**self.status['tls'], 'reload_ok': False}}, self.leaf),
                             ({**self.status, 'tls': {**self.status['tls'], 'active_ca_sha256': self.hashes[1]}}, self.leaf)):
            with self.subTest(status=status, peer=peer):
                self.proof.observe(status, self.context, peer)
                self.assertFalse((self.state / attestation.RECEIPT).exists())

    def test_invalid_challenges_and_foreign_roots_are_rejected(self):
        for value in ({**self.request, 'boot_id': str(uuid4())},
                      {**self.request, 'display_id': str(uuid4())},
                      {**self.request, 'roots': list(reversed(self.hashes))},
                      {**self.request, 'nonce': 'A' * 64},
                      {**self.request, 'owner_id': 'b' * 32},
                      {**self.request, 'expires_monotonic_ns': 110000},
                      {**self.request, 'expires_monotonic_ns': 70_000_100_000},
                      {**self.request, 'extra': True}):
            with self.subTest(value=value):
                self.challenge(value)
                with self.assertRaises(ValueError):
                    self.proof.observe(self.status, self.context, self.leaf)
                self.assertFalse((self.state / attestation.RECEIPT).exists())
        self.challenge(self.request)
        other = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        other.load_verify_locations(cadata=self.roots[0])
        self.proof.observe(self.status, other, self.leaf)
        self.assertFalse((self.state / attestation.RECEIPT).exists())

    def test_safe_interrupted_receipt_is_retried_but_symlinks_are_refused(self):
        self.challenge(self.request)
        pending = self.state / ('.' + attestation.RECEIPT + '.pending')
        pending.write_bytes(b'')
        pending.chmod(0o600)
        self.proof.observe(self.status, self.context, self.leaf)
        self.assertTrue((self.state / attestation.RECEIPT).exists())
        (self.state / attestation.RECEIPT).unlink()
        self.proof.last_nonce = None
        pending.symlink_to(self.owner)
        with self.assertRaises(ValueError):
            self.proof.observe(self.status, self.context, self.leaf)
        self.assertTrue(pending.is_symlink())
        self.assertEqual(self.owner.read_text(), 'a' * 32)

    def test_changed_challenge_is_not_acknowledged(self):
        self.challenge(self.request)
        original = attestation._private
        reads = [0]

        def changed(path):
            data = original(path)
            if path.name == attestation.CHALLENGE:
                reads[0] += 1
                if reads[0] == 2:
                    return data + b' '
            return data

        with patch.object(attestation, '_private', side_effect=changed):
            with self.assertRaises(ValueError):
                self.proof.observe(self.status, self.context, self.leaf)
        self.assertFalse((self.state / attestation.RECEIPT).exists())
        self.proof.observe(self.status, self.context, self.leaf)
        self.assertTrue((self.state / attestation.RECEIPT).is_file())
