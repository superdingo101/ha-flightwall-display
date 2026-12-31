"""Independent fixture and validation tests; no network or actual hardware."""

import unittest

import msgpack

from flightwall_bridge.protocol import (
    CONTENT_TYPE,
    FULL_ROW_WIDTH,
    encode_empty,
    encode_message,
)


def decode(payload):
    return msgpack.unpackb(payload, raw=False)


class ProtocolTests(unittest.TestCase):
    def test_custom_headline_is_bounded_and_keeps_message_independent(self):
        record = decode(encode_message("FIRST", "SECOND", headline="HOME STATUS"))["f"][0]
        self.assertEqual((record["al_name"], record["al_short"]), ("HOME STATUS", "HOME STATUS"))
        self.assertEqual((record["orig"], record["ac_name"]), ("FIRST", "SECOND"))
        self.assertEqual(decode(encode_message("X", headline="A" * 14))["f"][0]["al_name"], "A" * 14)
        for value in ("", " ", "A" * 15, "lowercase", "BAD!", "é", None, 1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                encode_message("TEST", headline=value)

    def test_matches_physical_profile_control(self):
        self.assertEqual(CONTENT_TYPE, "application/x-msgpack")
        self.assertEqual(
            decode(encode_message("GARAGE IS CLOSED", "0123456789ABCDEF")),
            {
                "v": 1,
                "f": [{
                    "ac_class": "Pass",
                    "ac_icao": "A320",
                    "ac_type": "LOCAL",
                    "ac_name": "0123456789ABCDEF",
                    "al_code": "",
                    "al_name": "HOME ASSISTANT",
                    "al_op": "",
                    "al_paint": "",
                    "al_short": "HOME ASSISTANT",
                    "alt_b": 1000.0,
                    "alt_g": 1000.0,
                    "cs": "LOCAL001",
                    "reg": "REG001",
                    "icao": "000001",
                    "orig": "GARAGE IS CLOSED",
                    "orig_iata": "LOC",
                    "orig_icao": "ZZZX",
                    "dest": "NOT A REAL FLIGHT",
                    "dest_iata": "HAA",
                    "dest_icao": "ZZZY",
                    "sqk": "0000",
                    "trk": 0.0,
                    "vel": 100.0,
                    "vr": 0.0,
                    "deltas": {
                        "alt_b": 0.0,
                        "alt_g": 0.0,
                        "vel": 0.0,
                        "trk": 0.0,
                        "vr": 0.0,
                        "dt": 0,
                    },
                }],
            },
        )

    def test_optional_line_matches_verified_single_space(self):
        for optional in (None, ""):
            with self.subTest(optional=optional):
                r = decode(encode_message("TEST", optional))["f"][0]
                self.assertEqual(r["ac_name"], " ")
        self.assertEqual(encode_message("TEST"), encode_message("TEST", ""))

    def test_clear_is_independent_empty_response(self):
        self.assertEqual(decode(encode_empty()), {"v": 1, "f": []})
        encode_message("TEST")
        self.assertEqual(decode(encode_empty()), {"v": 1, "f": []})

    def test_app_declared_width_and_character_policy(self):
        self.assertEqual(FULL_ROW_WIDTH, 20)
        for sample in ("A", "ABCDEFGHIJKLMNOPQRSTUVWXYZ"[:20],
                       "0123456789ABCDEFGHIJ", "  HELLO WORLD  "):
            with self.subTest(sample=sample):
                r = decode(encode_message(sample, sample))["f"][0]
                self.assertEqual(r["orig"], sample)
                self.assertEqual(r["ac_name"], sample)

    def test_reject_unsupported_line1(self):
        for value in ("", " ", "  ", "A" * 21, "lowercase", "HELLO\n",
                      "HELLO\r", "HELLO\t", "HELLO\x00", "é", "\u200b",
                      "TEST!", None, 1, True, b"BYTES", [], {}):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "line1 must"):
                    encode_message(value)

    def test_reject_unsupported_line2(self):
        for value in (" ", "  ", "Z"*21, "lowercase", "TEST\n",
                      "TEST\t", "TEST\x00", "é", 1, True, [], {}):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "line2 must"):
                    encode_message("VALID", value)

    def test_fixture_identity_bounds(self):
        for i, expected in ((1, "000001"), (999, "000999")):
            r = decode(encode_message("TEST", fixture_id=i))["f"][0]
            self.assertEqual(r["icao"], expected)
            self.assertEqual(r["cs"], "LOCAL" + expected[-3:])
            self.assertEqual(r["reg"], "REG" + expected[-3:])
        for value in (0, -1, 1000, 1.0, True, "001", None):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "fixture_id must"):
                    encode_message("TEST", fixture_id=value)

    def test_no_mutation_or_opaque_metadata(self):
        first = encode_message("FIRST", fixture_id=1)
        second = encode_message("SECOND", fixture_id=2)
        self.assertEqual(first, encode_message("FIRST", fixture_id=1))
        self.assertEqual(decode(first)["f"][0]["orig"], "FIRST")
        self.assertEqual(decode(second)["f"][0]["orig"], "SECOND")
        self.assertEqual(set(decode(second)), {"v", "f"})

    def test_errors_do_not_echo_invalid_text(self):
        invalid = "private lower text"
        with self.assertRaises(ValueError) as error:
            encode_message(invalid)
        self.assertNotIn(invalid, str(error.exception))


if __name__ == "__main__":
    unittest.main()
