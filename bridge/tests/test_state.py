"""Deterministic transition and replay tests using a fake monotonic clock."""
import unittest
from uuid import uuid4

import msgpack

from flightwall_bridge.state import (
    ControlError, DisplayState, DELIVERY_GRACE, MAX_OPERATIONS, RETRY_WINDOW,
)


class StateTests(unittest.TestCase):
    def setUp(self):
        self.now = 100.0
        self.state = DisplayState(clock=lambda: self.now)

    def body(self, **changes):
        return {
            "epoch": self.state.epoch,
            "expected_revision": self.state.revision,
            "operation_id": str(uuid4()),
            "line1": "GARAGE CLOSED",
            "ttl_seconds": 10,
            **changes,
        }

    def assert_error(self, code, method, body):
        with self.assertRaises(ControlError) as ctx:
            self.state.mutate(method, body)
        self.assertEqual(ctx.exception.code, code)

    def test_headline_replacement_and_retries(self):
        body = self.body(headline="HOME STATUS")
        receipt = self.state.mutate("set", body)
        record = msgpack.unpackb(self.state.snapshot()[1])["f"][0]
        self.assertEqual(record["al_name"], "HOME STATUS")
        self.assertEqual(self.state.mutate("set", body), receipt)
        self.assert_error("operation_conflict", "set", {**body, "headline": "OTHER"})
        self.state.mutate("set", self.body(line1="REPLACED"))
        self.assertEqual(msgpack.unpackb(self.state.snapshot()[1])["f"][0]["al_name"], "HOME ASSISTANT")
        self.assert_error("invalid_text", "set", self.body(headline="A" * 15))

    def test_expiry_and_clear_do_not_revive_previous_content(self):
        self.assertEqual(self.state.status()["desired_state"], "idle")
        first = self.state.mutate("set", self.body(ttl_seconds=60))
        self.now += 1
        second = self.state.mutate("set", self.body(line1="NEW"))
        self.state.record_served(second.revision)
        self.assertEqual(first.revision + 1, second.revision)
        self.now += 9.99
        rev, payload = self.state.snapshot()
        self.assertEqual(rev, second.revision)
        self.assertEqual(msgpack.unpackb(payload)["f"][0]["orig"], "NEW")
        self.now += .01
        rev, payload = self.state.snapshot()
        self.assertEqual(rev, second.revision + 1)
        self.assertEqual(msgpack.unpackb(payload), {"v": 1, "f": []})
        clear = self.body()
        del clear["line1"], clear["ttl_seconds"]
        self.state.mutate("clear", clear)
        self.assertEqual(self.state.status()["remaining_seconds"], 0)
        self.now += 100
        self.assertEqual(msgpack.unpackb(self.state.snapshot()[1])["f"], [])

    def test_retry_is_exact_and_does_not_extend_ttl(self):
        body = self.body()
        receipt = self.state.mutate("set", body)
        self.state.record_served(receipt.revision)
        self.now += 5
        self.assertEqual(self.state.mutate("set", body), receipt)
        self.assertAlmostEqual(self.state.status()["remaining_seconds"], 5)
        self.assert_error("operation_conflict", "set", {**body, "line1": "OTHER"})
        self.now += 5
        self.assertEqual(self.state.mutate("set", body), receipt)
        self.assertEqual(self.state.status()["desired_state"], "idle")
        self.now += RETRY_WINDOW
        self.assert_error("revision_conflict", "set", body)

    def test_compare_and_set_and_epoch_prevent_stale_mutations(self):
        body = self.body()
        self.state.mutate("set", body)
        self.assert_error("revision_conflict", "set", {**body, "operation_id": str(uuid4())})
        self.state = DisplayState(clock=lambda: self.now)
        self.assert_error("epoch_conflict", "set", body)
        self.assertEqual(self.state.status()["revision"], 0)

    def test_capacity_does_not_evict_live_receipts(self):
        first = self.body()
        receipt = self.state.mutate("set", first)
        for _ in range(MAX_OPERATIONS - 1):
            self.state.mutate("set", self.body())
        self.assert_error("operation_capacity", "set", self.body())
        self.assertEqual(self.state.mutate("set", first), receipt)
        self.now += RETRY_WINDOW
        self.state.expire()
        self.state.mutate("set", self.body())

    def test_validation_does_not_mutate(self):
        for changes, code in (
            ({"epoch": False}, "invalid_request"),
            ({"expected_revision": True}, "invalid_request"),
            ({"expected_revision": -1}, "invalid_request"),
            ({"operation_id": "bad"}, "invalid_request"),
            ({"ttl_seconds": True}, "invalid_ttl"),
            ({"ttl_seconds": 9}, "invalid_ttl"),
            ({"ttl_seconds": 3601}, "invalid_ttl"),
            ({"line1": "bad"}, "invalid_text"),
            ({"line2": 10}, "invalid_text"),
            ({"extra": 1}, "invalid_request"),
        ):
            with self.subTest(changes=changes):
                self.assert_error(code, "set", self.body(**changes))
                self.assertEqual(self.state.revision, 0)
        self.assert_error("invalid_request", "clear", self.body())
        self.assert_error("invalid_request", "set", [])
        self.assert_error("invalid_request", "other", {})
        body = self.body()
        del body["line1"]
        self.assert_error("invalid_request", "set", body)

    def test_serve_status_is_not_render_ack_and_contact_ages(self):
        self.assertFalse(self.state.status()["device_online"])
        revision, _ = self.state.snapshot()
        self.assertIsNone(self.state.status()["last_served_revision"])
        self.state.record_served(revision)
        self.assertTrue(self.state.status()["device_online"])
        self.state.mutate("set", self.body())
        self.state.record_served(self.state.revision)
        self.state.record_served(revision)
        self.assertEqual(self.state.status()["last_served_revision"], self.state.revision)
        self.now += 36
        self.assertFalse(self.state.status()["device_online"])
        self.assertEqual(self.state.status()["contact_age_seconds"], 36)

    def test_late_delivery_then_expires(self):
        receipt = self.state.mutate("set", self.body())
        self.now += 10
        status = self.state.status()
        self.assertEqual(status["desired_state"], "message")
        self.assertTrue(status["delivery_pending"])
        self.assertEqual(status["remaining_seconds"], 0)
        self.assertEqual(status["routing_remaining_seconds"], DELIVERY_GRACE)
        self.state.record_served(receipt.revision)
        self.assertEqual(self.state.status()["desired_state"], "idle")

    def test_no_delivery_hard_expires(self):
        self.state.mutate("set", self.body())
        self.now += 10 + DELIVERY_GRACE - .01
        self.assertEqual(self.state.status()["desired_state"], "message")
        self.now += .01
        self.assertEqual(self.state.status()["desired_state"], "idle")

    def test_stale_delivery_cannot_acknowledge_replacement(self):
        old = self.state.mutate("set", self.body())
        new = self.state.mutate("set", self.body(line1="NEW"))
        self.state.record_served(old.revision)
        self.now += 10
        self.assertEqual(self.state.status()["desired_state"], "message")
        self.assertTrue(self.state.status()["delivery_pending"])
        self.state.record_served(new.revision)
        self.assertEqual(self.state.status()["desired_state"], "idle")

    def test_clear_wins_over_late_delivery(self):
        old = self.state.mutate("set", self.body())
        clear = self.body()
        del clear["line1"], clear["ttl_seconds"]
        self.state.mutate("clear", clear)
        self.state.record_served(old.revision)
        self.assertEqual(self.state.status()["desired_state"], "idle")

    def test_long_message_routing_window_is_capped(self):
        self.state.mutate("set", self.body(ttl_seconds=3600))
        self.assertEqual(self.state.status()["routing_remaining_seconds"], 3600)
