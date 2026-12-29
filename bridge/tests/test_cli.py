"""Verify local-only config validation and bounded listener lifecycle."""
import asyncio
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from uuid import uuid4

import aiohttp

from flightwall_bridge.__main__ import load_config, read_private_token, run


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.token = self.root / "token"
        self.token.write_text("a" * 43)
        self.token.chmod(0o600)
        self.config = {
            "display_id": str(uuid4()), "label": "Lab", "device_source": "127.0.0.1",
            "token_file": str(self.token), "control_bind": "127.0.0.1",
            "control_port": 18081, "device_bind": "127.0.0.1", "device_port": 18080,
        }

    def load(self, **changes):
        path = self.root / "config.json"
        path.write_text(json.dumps({**self.config, **changes}))
        return load_config(path)

    def test_valid_loopback_config(self):
        enrollment, *listeners = self.load()
        self.assertEqual(enrollment.display_id, self.config["display_id"])
        self.assertNotIn(enrollment.token, repr(enrollment))
        self.assertEqual(listeners, ["127.0.0.1", 18081, "127.0.0.1", 18080, None])

    def test_reject_invalid_network_scope(self):
        for changes in (
            {"control_bind": "0.0.0.0"}, {"device_bind": "8.8.8.8"},
            {"device_source": "192.168.1.2"}, {"control_bind": "192.168.1.2"},
            {"control_port": 80}, {"device_port": 18081},
            {"device_port": True}, {"unknown": "value"},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.load(**changes)

    def test_token_permissions_symlink_and_size(self):
        self.token.chmod(0o644)
        with self.assertRaises(ValueError):
            self.load()
        self.token.chmod(0o600)
        alias = self.root / "alias"
        alias.symlink_to(self.token)
        with self.assertRaises(OSError):
            read_private_token(alias)
        self.token.write_text("a" * 257)
        with self.assertRaises(ValueError):
            self.load()


class LifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def test_listener_start_and_expiry(self):
        from flightwall_bridge.server import Enrollment
        # Reserve distinct ports until both have been selected.
        with socket.socket() as ctrl, socket.socket() as data:
            ctrl.bind(("127.0.0.1", 0))
            data.bind(("127.0.0.1", 0))
            cport, dport = ctrl.getsockname()[1], data.getsockname()[1]
        token = "a" * 43
        enrollment = Enrollment(str(uuid4()), "Lab", "127.0.0.1", token)
        config = (enrollment, "127.0.0.1", cport, "127.0.0.1", dport, None)
        task = asyncio.create_task(run(config, 1))
        try:
            async with aiohttp.ClientSession() as client:
                for _ in range(30):
                    try:
                        async with client.get(f"http://127.0.0.1:{cport}/v1/health", headers={"Authorization": "Bearer " + token}) as response:
                            self.assertEqual(response.status, 200)
                            break
                    except aiohttp.ClientConnectionError:
                        await asyncio.sleep(.01)
                else:
                    self.fail("control listener failed to start")
                async with client.post(f"http://127.0.0.1:{dport}/v2/flights") as response:
                    self.assertEqual(response.status, 200)
                    self.assertEqual(response.content_type, "application/x-msgpack")
                await asyncio.wait_for(task, timeout=3)
                for port in (cport, dport):
                    with self.assertRaises(OSError):
                        await asyncio.open_connection("127.0.0.1", port)
        finally:
            if not task.done():
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
