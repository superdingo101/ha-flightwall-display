# Stock FlightWall Mini — protocol observations

Status: experimental, one owner-authorized Mini with stock firmware; not a supported public vendor API. Evidence is dated 2026-12-26. No production payloads, device identifiers, credentials, private locations, vendor assets, or photographs from a private home are included. Tested device: FlightWall Mini, stock firmware 4.2.6, mobile app 5.2.0 (owner-confirmed System screen). Other model/firmware/app combinations and further acceptance tests remain outstanding.

> Historical protocol experiments, not installation instructions. Later owner acceptance established the supported two full-width message rows, optional heading, dynamic lifecycle, HA toggle example and on-demand native flight recovery on a dedicated gateway. See [development status](development-status.md).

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

Rows 1/3/4 full width; rows 2/5 split. App explicitly reports 10 characters for row 2 slots, and simultaneous split-slot rendering was observed. Empty slots and repeating the same field in multiple slots were demonstrated. Full-width maximum, per-field allowed characters, title and short-name fallbacks, numeric formatting outside the tested values/units, and general layout independence require additional tests. Route is not an arbitrary seventh free-form string.

## Numeric slot rendering

Tested No Logo geometry: row 2 left altitude, row 2 right speed, row 5 left track, row 5 right vertical rate, other rows locally authored text. Stock units were ft, mph, deg, fpm. Two independently generated, visibly labeled records had the following values and physical output:

| Field | NUMERIC A input → rendered | NUMERIC B input → rendered | Supported inference |
| --- | --- | --- | --- |
| Altitude | `alt_b=1000.0`, `alt_g=2000.0` → `3.3kft` | `alt_b=3000.0`, `alt_g=4000.0` → `9.8kft` | Uses barometric altitude when both are present in these fixtures, meters → feet; abbreviated thousands with one decimal at these magnitudes |
| Speed | `vel=100.0` → `224mph` | `vel=200.0` → `447mph` | m/s → mph, rounded to whole units |
| Track | `trk=123.4` → `123deg` | `trk=270.6` → `271deg` | Degrees, rounded to whole units |
| Vertical rate | `vr=-5.0` → `-984fpm` | `vr=4.0` → `+787fpm` | m/s → ft/min, rounded to whole units with explicit positive/negative sign |

Both frames physically rendered in the configured split slots. One control and seven probe responses were served, approximately ten seconds apart; the time-bounded run and firewall cleanup passed. No captured aircraft records or opaque metadata were required. Units, rounding and suffixes are firmware-controlled. These slots are not verified arbitrary text channels; a profile may map compatible numeric quantities only when the selected units and semantic meaning agree. Do not disguise unrelated HA quantities with misleading aircraft units. Altitude fallback when barometric altitude is missing, abbreviation thresholds, zero/negative/boundary behavior, alternate unit preferences, and whether all geometries use identical formatting remain untested.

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

## Timing and configured-device cold start

- Repeated established-session synthetic test: no `Configuring...` interruption observed; a brief clock transition was reported on one short run.
- Three-minute static repeated-record test: first control at about 8 s, updated probe at about 18 s, one control and 17 identical probes about 10 s apart. HA content remained visible without an idle clock, and normal flights resumed directly after scoped rollback. [Evidence](https://github.com/superdingo101/ha-flightwall-display/issues/1#issuecomment-8111862572). This is not indefinite-persistence evidence.
- Configured-device cold start: flight-response path locally served synthetic data before the display was powered on; the display cycled connection/Wi-Fi screens and first requested a local response at about 124 s. The new `BOOT LOCAL PASS` headline appeared after reconnect, with six probes served. The temporary redirect was removed and ordinary flights returned following about 10 s of clock display. All test rules were removed. Ordinary vendor connectivity remained enabled, so this is not proof of offline boot or cold provisioning. [Evidence](https://github.com/superdingo101/ha-flightwall-display/issues/1#issuecomment-8111975644).

## Rotation and hybrid display evidence

- **Synthetic interspersed frames:** an independently authored two-record control was followed by a three-record probe, using distinct local placeholder identities. After initial A/B rotation, the device consistently rendered A → HA → B → A at its configured three-second per-frame dwell. One control and eight probes were served, approximately ten seconds apart; rollback checks passed. This tests firmware rotation only, not live aircraft feed mixing, exact arbitrary scheduling or independent per-message dwell. [Evidence](https://github.com/superdingo101/ha-flightwall-display/issues/1#issuecomment-8112033741).
- **Selective recorded-flight override:** with the Default logo-bearing layout, an owner-authorized recorded commercial response was used as the local control and the probe changed only the `dest` field to `HA: GARAGE CLOSED`. Opaque `ch` metadata was omitted. The physical display showed the original airline graphic, airline title, route, aircraft type and origin, with the HA marker replacing the full-width fifth (destination) row. One control and eight probes were served, roughly ten seconds apart; scoped cleanup passed. This verifies one specific field/preset combination using recorded data, not real-time HA or flight-feed delivery. No recorded aircraft data or vendor artwork is distributed. [Evidence](https://github.com/superdingo101/ha-flightwall-display/issues/1#issuecomment-8112119594).

## Passive graphics discovery

- Established-session passive capture (180 seconds maximum, stock connectivity and configuration unchanged): 258 captured packets, zero kernel drops. Readable HTTP requests were only `POST /v2/flights`; observed response types were MessagePack and HTML, with HTTP 200 and 502 statuses. No readable asset GET requests and no outbound TCP/UDP port 443 packets were observed. Counts in the packet-level parser may include duplicate matches; this is not a reconstructed HTTP transaction count. The owner subsequently confirmed seeing several different stock airline logos during this capture. The result therefore establishes only the absence of observed separate asset transfers in that sample, not whether logos are compiled into firmware, persistently cached, obtained at startup, or conveyed in another form. Stock color graphics have been observed previously; independent text colors and custom graphics remain unverified. - Configured-device startup capture (300 seconds maximum, following a normal power cycle): 205 packets captured, zero kernel drops; readable HTTP requests only `POST /v2/flights`. DNS queries included the flight API, another vendor service and an anonymized other host. There were 64 outbound TCP port 443 packets and no outbound UDP port 443 packets. No readable separate image/asset transfers were identified; the encrypted traffic's contents and purpose remain unknown. Together these tests show multiple logos can render in established operation without an observed per-logo network download, but do not distinguish embedded graphics from persistent/startup caching. Do not intercept TLS or alter startup traffic. Next: characterize logo selection with independently controlled changes to observed airline fields.


- **Synthetic stock-logo selection screening:** the locally authored one-record control had empty `al_code`, `al_op`, and `al_paint`; the probe set all three to the same observed commercial carrier code. Every other field was identical, with no captured aircraft records or opaque metadata. The owner observed the intended synthetic text with the generic aircraft silhouette only; no stock airline logo appeared. One control and seven probes were served and rollback passed. This does not establish that the firmware accepted the identifier-only update versus retained its existing rendered frame, since the visible text and identity were identical. The three identifiers alone are not yet demonstrated sufficient. Follow-up should use distinct, visibly labeled synthetic frames to separate record refresh from graphics selection, then compare against an authorized recorded-flight positive control if needed.

- **Synthetic stock-logo selection confirmed:** a labeled, independent four-frame screening experiment rendered the control (empty airline identifiers) and PREFIX ONLY (empty airline identifiers, carrier-prefixed synthetic callsign) with the generic airplane silhouette. CODE ONLY (all three observed airline identifiers populated, non-carrier-prefixed synthetic callsign) and BOTH (identifiers populated and carrier-prefixed synthetic callsign) displayed the existing multicolor carrier graphic. All four frames were visibly distinguishable; one control and eight probes were served, and scope-limited cleanup passed. No actual aircraft record or opaque metadata was needed. This confirms that the tested identifier combination can select an existing stock graphic independently of genuine flight data and that the tested callsign prefix is neither sufficient nor necessary in these fixtures. Frame identifiers, registration placeholders and visible markers also differed, so this is a screening result, not a proof about each individual identifier or cache semantics. Custom graphics, text color control, asset storage and general supported identifier selection remain unverified. Next: isolate `al_code`, `al_op`, and `al_paint` through separate labeled fresh synthetic records. No stock graphics, photographs or real aircraft records are distributed.

- **Single-field stock-logo selection:** four independent, visibly labeled synthetic records with fresh local identity placeholders tested all three airline identifier fields populated, then each field populated individually with the same observed carrier code. ALL THREE and AL_CODE showed the existing multicolor airline graphic; AL_OP and AL_PAINT each showed the generic aircraft silhouette. One control and eight probes were served, with rollback verification passed. This demonstrates that `al_code` alone is sufficient for selection of the tested existing graphic in this firmware/preset, and neither `al_op` nor `al_paint` alone is sufficient with the tested value. It does not establish precedence for conflicting values, general code acceptance, dynamic graphic replacement for a reused identity, asset download behavior or custom image support. No proprietary art, private capture or real aircraft record is distributed.

- **Multiple stock logos and unknown-code fallback:** independent labeled synthetic records using only `al_code` selected the matching existing color graphics for two observed carrier codes (`AAL`, `UAL`); the experimental `ZZZ` value rendered the generic aircraft silhouette. The simultaneous bounded passive capture contained 78 outbound packets, zero kernel drops, readable HTTP requests only to `/v2/flights`, and zero outbound TCP/UDP port 443 packets. One control and eight probes were served; rollback passed. No per-logo transfer or fallback-related asset lookup was observed in this sample, supporting local availability of the tested artwork (embedded or cached, not distinguished). No inference of arbitrary code recognition, modifiable storage, custom-image input or text-color control. Investigate the authorized app settings/configuration mechanism before attempting further graphic capability tests; do not invent undocumented graphic fields or manipulate encrypted startup traffic.

## App configuration baseline

- On mobile app 5.2.0 with stock Mini firmware 4.2.6, the owner found no font, text-size or color controls in the app. The System screen offers a direct-connect workflow for Wi-Fi changes and factory reset; these controls were not exercised. This is an observed UI limitation, not proof that the hardware or firmware cannot render other styles. Existing airline graphics demonstrate multicolor rendering, not per-field text-color or custom-image capabilities.
- A reversible ordinary display-speed setting change and restoration was observed as described below. Do not alter encrypted traffic, probe paid features or change device enrollment. Keep the original display configuration intact. Custom typography, text colors, user-authored graphics and MDI icons remain capability-gated.

- **Passive display-speed experiment:** the owner was prompted to change display speed from 3 s to 10 s at elapsed 30 s and restore 3 s at 90 s. During the 120-second capture, 268 packets were observed with zero kernel drops: 191 port-80 packets and 77 port-443 packets (bidirectional; packet counts, not transactions). Port 443 was otherwise quiet, with 17 packets at 50–60 s and 8 at 60–70 s, then 24 at 100–110 s and 28 at 110–120 s. Port-80 traffic continued in every ten-second bucket. This is temporal correlation with the requested settings changes, consistent with a separate configuration channel, not proof of encrypted content, transport semantics, or the precise time the device applied changes. Owner confirmed `Configuring...` appeared on both changes, roughly 10 seconds after the app accepted each new value. The precise moment the speed was applied and the configuration transport contents remain unverified. Ordinary settings changes can visibly interrupt rendering, unlike established-session synthetic content updates that were observed to transition seamlessly. Do not use repeated stock configuration changes for mixed-frame rotation; independently applied layouts remain capability-gated. No network changes or payloads saved to disk.

## Empty-response clear and stock recovery

A 90-second bounded local test first served a single independently authored synthetic record marked `HOME ASSISTANT`, then repeatedly served the independently authored empty MessagePack object `{"v": 1, "f": []}`. No recorded aircraft data or opaque metadata was used. One control was served at about 2 s after route activation; eight empty probes followed, starting about 12 s after activation and approximately ten seconds apart. The owner observed the HA frame for about ten seconds, then the configured clock/no-flights screen for the remainder of the test. Normal aircraft tracking resumed after the temporary redirect was removed; no test-port firewall rules remained.

This verifies an explicit empty-response path for clearing current displayed content on this configured Mini while polling continues. It does not prove an exact TTL implementation, physical erasure during network loss, or automatic return to live flights while the route is still diverted. Clock is the configured no-flights screen, not necessarily every user's idle preference. Whether a configuring interruption occurred in this particular run was not explicitly reported.

The photographed logo-bearing layout also rendered native combined numeric labels (`Alt:3.3kft,Spd:224mph` and `Trk:0deg,Vr:0fpm`), the generic aircraft silhouette and the composed route. Zero vertical rate was shown without a sign in this layout. The selected preset name was not explicitly confirmed. In particular, this test did not exercise the proposed three-line No Logo profile with empty split rows.

## Conservative local text profile and blank lines

On Mini 4.2.6 / app 5.2.0, configure No Logo: row 1 Airline, both row 2 slots Empty, row 3 Origin, row 4 Aircraft type, both row 5 slots Empty. Three synthetic records used a fixed `HOME ASSISTANT` headline and the following two message fields:

| `orig` | `ac_name` | Physical result |
| --- | --- | --- |
| `GARAGE IS CLOSED` (16 chars) | `0123456789ABCDEF` (16 chars) | Both lines fully visible; both split rows blank |
| `EMPTY LINE TEST` | empty string | Row 4 displayed firmware fallback `N/A` |
| `SPACE LINE TEST` | a single ASCII space | Row 4 visually blank |

All three photographed screens had the intended fixed title and no logo. One control and eight probe responses were served at roughly ten-second intervals; the scoped 90-second test and cleanup passed. No real aircraft records or opaque metadata used. For this profile only, encode an omitted optional second line as a single ASCII space, not an empty string. The owner subsequently confirmed that the stock app reports 20 characters for full-width rows. The encoder prototype targets this declared 20-character limit with uppercase Latin letters, digits and spaces. A 20-character origin example previously rendered; the current aircraft-name test proves 16 characters, so a full 20-character aircraft-name boundary must be observed in bridge acceptance before advertising full-width output. No general per-glyph proof or longer limit is claimed. Other fields and layouts may have different fallback/width behavior. The actual bridge API, dynamic replacement, expiration, device disconnect/cache behavior, long-run reliability and production enrollment are not proven by these fixtures.

## Still open

- Cold start without ordinary vendor connectivity, factory provisioning, and the cause of the approximately two-minute reconnection interval remain unknown. The configured device cold-started successfully with local-only generated responses on the flight path, while other normal connectivity remained available.
- Minimal field requirements and broader field-specific bounds, unsupported values, ordering beyond the tested synthetic sequence, and genuine live-feed mixing. The scoped message lifecycle and native recovery were subsequently accepted.
- Logo selection and user-authored graphics (including permitted rendering of local MDI icons), layout read/apply/restore, hybrid row/slot mappings beyond the verified destination row, additional entity types/templates beyond the observed HA toggle, and configurable mixed rotation.
- Broader network enrollment, including ordinary home Wi-Fi; the dedicated-gateway Compose install has scoped acceptance, and the temporary experiments above are not installation methods.
- Additional hardware, firmware, HA versions and independent installations.

No claim that `ch` is optional for every firmware/session, that the display is completely cloud-independent, or that any unverified capabilities are supported. Complete [issue #1](https://github.com/superdingo101/ha-flightwall-display/issues/1) and follow the [roadmap](roadmap.md).
