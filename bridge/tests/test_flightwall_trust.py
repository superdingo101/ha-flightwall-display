"""Validate that trust bundles cannot silently add or replace authorities."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'deploy'))
import stage
import flightwall_trust as trust


class TrustTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)
        cls.cas = []
        for number in range(3):
            directory = cls.root / str(number)
            directory.mkdir()
            stage.generate_ca(directory)
            cls.cas.append((directory / 'ca.pem').read_bytes())
        cls.leaf = cls.root / 'leaf'
        cls.leaf.mkdir()
        stage.generate_leaf(cls.root / '0', cls.leaf, '192.168.56.10')

    def test_exact_roots_only(self):
        self.assertEqual(len(trust.combined_context(self.cas[0]).get_ca_certs()), 1)
        self.assertEqual(len(trust.combined_context(self.cas[0] + self.cas[1]).get_ca_certs()), 2)
        for value in (b'', self.cas[0] + self.cas[0], b'ignored\n' + self.cas[0],
                      b''.join(self.cas), (self.leaf / 'cert.pem').read_bytes()):
            with self.subTest(length=len(value)), self.assertRaises((ValueError, OSError)):
                trust.combined_context(value)

    def test_reject_symlink_writable_and_hard_linked_files(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(trust, 'ROOT_UID', os.getuid()):
            root = Path(tmp)
            ca = root / 'ca.pem'
            ca.write_bytes(self.cas[0])
            ca.chmod(0o444)
            self.assertEqual(trust.read_bundle(ca), self.cas[0])
            link = root / 'link.pem'
            link.symlink_to(ca)
            with self.assertRaises(OSError):
                trust.read_bundle(link)
            hard = root / 'hard.pem'
            os.link(ca, hard)
            with self.assertRaises(ValueError):
                trust.read_bundle(ca)
            hard.unlink()
            ca.chmod(0o644)
            with self.assertRaises(ValueError):
                trust.read_bundle(ca)
