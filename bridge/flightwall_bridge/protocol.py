"""Pure encoder for the owner-tested Mini No Logo text profile.

This is an experimental fixture encoder, not a vendor API or network client.
No captured inputs, credentials, external calls or device configuration.
"""

from __future__ import annotations

import re

import msgpack

CONTENT_TYPE = "application/x-msgpack"
FULL_ROW_WIDTH = 20  # app-declared; row 4's 20-character test remains outstanding
HEADLINE = "HOME ASSISTANT"
HEADLINE_WIDTH = 14  # conservative: physically rendered 14-character headings
_TEXT = re.compile(rf"[A-Z0-9 ]{{1,{FULL_ROW_WIDTH}}}")


def _validate_line(value: str, name: str) -> str:
    if type(value) is not str or not _TEXT.fullmatch(value) or not value.strip():
        raise ValueError(
            f"{name} must contain 1-{FULL_ROW_WIDTH} uppercase ASCII letters, digits or "
            "spaces, including at least one non-space character"
        )
    return value


def encode_message(
    line1: str, line2: str | None = None, *, fixture_id: int = 1,
    headline: str = HEADLINE,
) -> bytes:
    """Encode a single fully synthetic message for local display testing.

    Optional line 2 maps to a space (the tested empty-string fallback is N/A).
    Fixture IDs are bounded local placeholders, not aircraft or device IDs.
    The caller must separately manage identity/revision and expiry.
    """
    line1 = _validate_line(line1, "line1")
    headline = _validate_line(headline, "headline")
    if len(headline) > HEADLINE_WIDTH:
        raise ValueError(f"headline must contain at most {HEADLINE_WIDTH} characters")
    if line2 is None or (type(line2) is str and line2 == ""):
        line2 = " "
    else:
        line2 = _validate_line(line2, "line2")
    if type(fixture_id) is not int or not 1 <= fixture_id <= 999:
        raise ValueError("fixture_id must be an integer from 1 to 999")

    suffix = f"{fixture_id:03d}"
    record = {
        "ac_class": "Pass",
        "ac_icao": "A320",
        "ac_type": "LOCAL",
        "ac_name": line2,
        "al_code": "",
        "al_name": headline,
        "al_op": "",
        "al_paint": "",
        "al_short": headline,
        "alt_b": 1000.0,
        "alt_g": 1000.0,
        "cs": "LOCAL" + suffix,
        "reg": "REG" + suffix,
        "icao": suffix.zfill(6),
        "orig": line1,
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
    }
    return msgpack.packb({"v": 1, "f": [record]}, use_bin_type=True)


def encode_empty() -> bytes:
    """Encode the verified local no-flight response, not a stock-mode switch."""
    return msgpack.packb({"v": 1, "f": []}, use_bin_type=True)
