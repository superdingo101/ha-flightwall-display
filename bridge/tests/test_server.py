"""Real loopback HTTP traffic against both bridge listeners, no vendor calls."""
import asyncio
import unittest
from unittest.mock import patch
from uuid import uuid4

import aiohttp
from aiohttp.test_utils import TestClient, TestServer
import msgpack

from flightwall_bridge.server import Enrollment, make_apps, DEVICE_LIMIT
from flightwall_bridge.state import DisplayState
from routing.lease import lease_for


class ServerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.now = 100.0
        self.state = DisplayState(clock=lambda: self.now)
        self.enrollment = Enrollment(str(uuid4()), "Lab display", "127.0.0.1", "a" * 43)
        self.headers = {"Authorization": "Bearer " + self.enrollment.token}
        self.path = "/v1/displays/" + self.enrollment.display_id
        control, data = make_apps(self.enrollment, self.state)
        self.control = TestClient(TestServer(control))
        self.data = TestClient(TestServer(data))
        await self.control.start_server()
        await self.data.start_server()

    async def asyncTearDown(self):
        await self.data.close()
        await self.control.close()

    def body(self, **kwargs):
        return {
            "epoch": self.state.epoch,
            "expected_revision": self.state.revision,
            "operation_id": str(uuid4()),
            "line1": "ABCDEFGHIJKLMNOPQRST",
            "line2": "01234567890123456789",
            "ttl_seconds": 10,
            **kwargs,
        }

    async def poll(self):
        async with self.data.post("/v2/flights", data=b"simulated device request") as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(response.content_type, "application/x-msgpack")
            self.assertEqual(response.headers.get("Connection"), "close")
            return msgpack.unpackb(await response.read(), raw=False)

    async def call(self, method, path, status, *, headers=None, **kwargs):
        async with self.control.request(method, path, headers=headers or {}, **kwargs) as response:
            self.assertEqual(response.status, status, await response.text())
            return await response.json()

    async def test_complete_vertical_slice(self):
        health = await self.call("GET", "/v1/health", 200, headers=self.headers)
        self.assertEqual(health, {"api_version": 1, "ready": True})
        descriptors = await self.call("GET", "/v1/displays", 200, headers=self.headers)
        self.assertEqual(descriptors["displays"][0]["id"], self.enrollment.display_id)
        self.assertEqual(descriptors["displays"][0]["capabilities"]["headline_width"], 14)
        self.assertEqual(await self.poll(), {"v": 1, "f": []})
        result = await self.call("PUT", self.path + "/message", 200, headers=self.headers, json=self.body())
        status = await self.call("GET", self.path, 200, headers=self.headers)
        self.assertEqual(status["last_served_revision"], 0)
        self.assertEqual(status["revision"], result["revision"])
        payload = await self.poll()
        record = payload["f"][0]
        self.assertEqual(record["orig"], "ABCDEFGHIJKLMNOPQRST")
        self.assertEqual(record["ac_name"], "01234567890123456789")
        status = await self.call("GET", self.path, 200, headers=self.headers)
        self.assertEqual(status["last_served_revision"], result["revision"])
        self.assertNotIn("line1", str(status))
        self.now += 10
        self.assertEqual(await self.poll(), {"v": 1, "f": []})
        await self.call("PUT", self.path + "/message", 200, headers=self.headers, json=self.body(line2=""))
        self.assertEqual((await self.poll())["f"][0]["ac_name"], " ")
        clear = self.body()
        del clear["line1"], clear["line2"], clear["ttl_seconds"]
        await self.call("DELETE", self.path + "/message", 200, headers=self.headers, json=clear)
        self.assertEqual(await self.poll(), {"v": 1, "f": []})

    async def test_control_scope_and_listener_separation(self):
        await self.call("GET", "/v1/health", 401)
        await self.call("GET", "/v1/health", 401, headers={"Authorization": "Bearer wrong"})
        await self.call("GET", "/v1/displays/" + str(uuid4()), 404, headers=self.headers)
        await self.call("GET", "/v1/health?token=secret", 400, headers=self.headers)
        await self.call("POST", "/v2/flights", 404, headers=self.headers)
        async with self.data.get("/v1/health") as response:
            self.assertEqual(response.status, 404)
        async with self.data.get("/v2/flights") as response:
            self.assertEqual(response.status, 405)
        async with self.data.post("/v2/flights?unexpected=yes") as response:
            self.assertEqual(response.status, 400)

    async def test_rotation_ca_offer_is_unavailable_over_plaintext(self):
        control, _ = make_apps(self.enrollment, self.state,
                               tls_rotation_bundle=lambda: "not a real certificate")
        async with TestClient(TestServer(control)) as client:
            async with client.get(self.path + "/rotation/ca", headers=self.headers) as response:
                self.assertEqual(response.status, 404)

    async def test_rotation_exchange_is_unavailable_over_plaintext(self):
        control, _ = make_apps(self.enrollment, self.state, rotation_exchange=object())
        async with TestClient(TestServer(control)) as client:
            async with client.get(self.path + "/rotation/challenge", headers=self.headers) as response:
                self.assertEqual(response.status, 404)
            async with client.put(self.path + "/rotation/registration", headers=self.headers,
                                  json={}) as response:
                self.assertEqual(response.status, 404)

    async def test_late_device_poll_remains_routable_then_expires(self):
        await self.call("PUT", self.path + "/message", 200, headers=self.headers, json=self.body())
        self.now += 10
        pending = await self.call("GET", self.path, 200, headers=self.headers)
        self.assertEqual(pending["remaining_seconds"], 0)
        self.assertTrue(pending["delivery_pending"])
        self.assertGreater(lease_for(pending, self.enrollment.display_id, 0), 0)
        self.assertEqual((await self.poll())["f"][0]["orig"], "ABCDEFGHIJKLMNOPQRST")
        status = await self.call("GET", self.path, 200, headers=self.headers)
        self.assertEqual(status["desired_state"], "idle")
        self.assertEqual(lease_for(status, self.enrollment.display_id, 0), 0)

    async def test_incomplete_device_response_does_not_count_as_delivery(self):
        await self.call("PUT", self.path + "/message", 200, headers=self.headers, json=self.body())
        with patch("aiohttp.web_protocol.RequestHandler.log_exception"), \
                patch("flightwall_bridge.server.web.Response.write_eof",
                      side_effect=ConnectionResetError("simulated disconnect")):
            with self.assertRaises((aiohttp.ClientError, asyncio.TimeoutError, ConnectionError)):
                async with self.data.post("/v2/flights", data=b"poll") as response:
                    await asyncio.wait_for(response.read(), timeout=2)
        self.now += 11
        pending = await self.call("GET", self.path, 200, headers=self.headers)
        self.assertTrue(pending["delivery_pending"])
        self.assertIsNone(pending["last_served_revision"])
        self.assertEqual(pending["desired_state"], "message")
        self.assertEqual((await self.poll())["f"][0]["orig"], "ABCDEFGHIJKLMNOPQRST")
        self.assertEqual((await self.call("GET", self.path, 200, headers=self.headers))["desired_state"], "idle")

    async def test_unrelated_source_even_with_forged_header(self):
        control, data = make_apps(Enrollment(str(uuid4()), "Other", "127.0.0.2", "b" * 43))
        async with TestClient(TestServer(data)) as stranger:
            async with stranger.post("/v2/flights", headers={"X-Forwarded-For": "127.0.0.2"}) as response:
                self.assertEqual(response.status, 403)

    async def test_bad_input_and_size_limit(self):
        for payload in (b'{"x":1,"x":2}', b'{"x":NaN}', b'\xff', b'{bad'):
            result = await self.call("PUT", self.path + "/message", 400, headers={**self.headers, "Content-Type": "application/json"}, data=payload)
            self.assertEqual(result["error"], "invalid_json")
        await self.call("PUT", self.path + "/message", 415, headers=self.headers, data=b"raw")
        await self.call("PUT", self.path + "/message", 413, headers={**self.headers, "Content-Type": "application/json"}, data=b"x" * 4097)
        await self.call("PUT", self.path + "/message", 400, headers=self.headers, json=self.body(line1="invalid private text"))
        await self.call("PUT", self.path + "/message", 400, headers=self.headers, json=self.body(ttl_seconds=True))
        async with self.data.post("/v2/flights", data=b"x"*(DEVICE_LIMIT+1)) as response:
            self.assertEqual(response.status, 413)
        self.assertEqual(self.state.revision, 0)

    async def test_racing_mutations_one_winner_and_safe_retry(self):
        body1 = self.body()
        body2 = self.body(line1="OTHER")
        async def submit(body):
            async with self.control.put(self.path + "/message", headers=self.headers, json=body) as response:
                return response.status, await response.json()
        results = await asyncio.gather(submit(body1), submit(body2))
        self.assertCountEqual([r[0] for r in results], [200, 409])
        index = next(i for i, r in enumerate(results) if r[0] == 200)
        self.assertEqual(await submit((body1, body2)[index]), results[index])
        self.assertEqual(self.state.revision, 1)


