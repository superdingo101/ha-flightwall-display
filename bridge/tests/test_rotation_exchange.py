"""The unprivileged bridge can exchange bounded rotation messages only."""
import json
import os
from pathlib import Path
import tempfile
import unittest

from flightwall_bridge.rotation_exchange import RotationExchange


class RotationExchangeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.mailbox = self.root / 'mailbox'
        self.mailbox.mkdir(mode=0o700)
        self.path = self.root / 'challenge.json'
        self.exchange = RotationExchange(self.mailbox, self.path, root_uid=os.getuid())

    def test_bounded_message_and_atomic_replacement(self):
        self.exchange.publish('registration', {'value': 'one'})
        file = self.mailbox / 'registration.json'
        self.assertEqual(json.loads(file.read_bytes()), {'value': 'one'})
        self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        self.exchange.publish('registration', {'value': 'two'})
        self.assertEqual(json.loads(file.read_bytes()), {'value': 'two'})
        for name, value in (('../other', {}), ('registration', []),
                            ('acknowledgment', {'value': 'x' * 4096})):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.exchange.publish(name, value)
        self.assertEqual(list(self.mailbox.iterdir()), [file])

    def test_challenge_requires_root_owned_regular_read_only_file(self):
        self.assertIsNone(self.exchange.challenge())
        self.path.write_text('{"nonce":"abc"}')
        self.path.chmod(0o444)
        self.assertEqual(self.exchange.challenge(), {'nonce': 'abc'})
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            self.exchange.challenge()
        self.path.unlink()
        self.path.symlink_to(self.root / 'missing')
        with self.assertRaises(OSError):
            self.exchange.challenge()

    def test_unsafe_mailbox_is_refused(self):
        self.mailbox.chmod(0o755)
        with self.assertRaises(ValueError):
            self.exchange.publish('registration', {})
