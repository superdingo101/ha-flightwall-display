# Stock FlightWall Mini — protocol observations

Status: experimental, one owner-authorized Mini with stock firmware; not a supported public vendor API. Evidence is dated 2026-12-26. No production payloads, device identifiers, credentials, private locations, vendor assets, or photographs from a private home are included. The device/app firmware version matrix and further acceptance tests remain outstanding.

## Physical rendering

| Slot in tested No Logo layout | Source | Verified output / constraint |
| --- | --- | --- |
| 1 | `al_name` | Full airline text, independently authored headline |
| 2 left | `cs` | Callsign text, including colon in `IN:72F` |
| 2 right | `reg` | `REG123` rendered; `OUT:64F` instead rendered fallback callsign; precise character/length rules unknown |
| 3 | `orig` | Independently authored origin text, including a 20-character example |
| 4 | `ac_name` | Independently authored aircraft-name text |
| 5 left | `dest` | Independent destination text; long value clipped with ellipsis |
| 5 right | `orig_iata` and `dest_iata` | Firmware-composed string with hyphen, e.g. `FAN-OFF` |

Rows 1/3/4 full width; rows 2/5 split. App explicitly reports 10 characters for row 2 slots, and simultaneous split-slot rendering was observed. Empty slots and repeating the same field in multiple slots were demonstrated. Full-width maximum, per-field allowed characters, title and short-name fallbacks, numeric formatting, and general layout independence require additional tests. Route is not an arbitrary seventh free-form string.

## Independently authored response

The following is the original synthetic fixture used in the successful physical test. All values are local test placeholders or structural values, not captured aircraft information; never send this payload to an external service. The public standard aircraft-type code is used only as a fixture value. Neither response contains `ch`; no vendor data, external query, device-specific secret or packet capture is needed to generate it. This is a reproducible starting point, not a minimal or stable protocol specification.

```python
import msgpack

def build(headline):
    return {
        "v": 1,
        "f": [{
            "ac_class": "Pass",
            "ac_icao": "A320",
            "ac_type": "LOCAL",
            "ac_name": "DINNER AT 6 PM",
            "al_code": "",
            "al_name": headline,
            "al_op": "",
            "al_paint": "",
            "al_short": "LOCAL",
            "alt_b": 1000.0,
            "alt_g": 1000.0,
            "cs": "IN:72F",
            "reg": "REG123",
            "icao": "000001",
            "orig": "GARAGE CLOSED",
            "orig_iata": "FAN",
            "orig_icao": "ZZZX",
            "dest": "EV 85%",
            "dest_iata": "OFF",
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
                "dt": 0
            }
        }]
    }

for headline in ("SYNTH CONTROL", "HA INDEPENDENT"):
    response = build(headline)
    payload = msgpack.packb(response, use_bin_type=True)
    assert msgpack.unpackb(payload, raw=False) == response
    assert "ch" not in response
    print(headline, len(payload))
```

Observed output: 416 bytes and 417 bytes. Both distinct headlines and all six remaining intended values physically rendered. The local experiment served one control and eight probes at about 10-second polling intervals; temporary routing/input rules removed and transient service deactivated. See [sanitized experiment evidence](https://github.com/superdingo101/ha-flightwall-display/issues/1#issuecomment-8111536031).

Earlier observations: 27 captured successful responses yielded 88 records and seven field-name schemas. Commercial records included `al_code`, `al_name`, `al_op`, `al_paint`, `al_short`, `dest`, `dest_iata`, `dest_icao`; the initial general-aviation records did not. Ground state, track, vertical rate and altitude fields varied in presence. The protocol adapter must handle optional fields and must not assume the example schema is universal.

## Still open

- Cold start without a previously served flight response in the test session; whether startup needs ordinary authorized vendor connectivity for configuration or assets remains unknown.
- Minimal field requirements, field-specific bounds, unsupported values, repeated updates, expiry, mixed record ordering and real-flight restoration.
- Logo selection and user-authored graphics, layout read/apply/restore, hybrid row/slot overrides, and configurable mixed rotation.
- Secure, explicitly authorized production network enrollment and bridge control interface; the temporary test setup is not a general installation method.
- Hardware/firmware compatibility and real HA integration acceptance.

No claim that `ch` is optional for every firmware/session, that the display is completely cloud-independent, or that any unverified capabilities are supported. Complete [issue #1](https://github.com/superdingo101/ha-flightwall-display/issues/1) and follow the [roadmap](roadmap.md).
