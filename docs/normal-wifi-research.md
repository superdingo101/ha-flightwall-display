# Normal Wi-Fi provisioning research

**Research only: no supported normal-LAN routing mode is implemented here.**
The goal is to keep a stock FlightWall on the owner's ordinary Wi-Fi without
requiring a permanent companion access point.

## Static application evidence

An owner-provided Android app package, version 5.2.0, contains Hermes bytecode
version 96. An offline parser checked the bytecode footer, decoded 88,411 string
table entries and walked all 40,523 function instruction streams without a
decode error. The instruction map was checked against the open-source
[Hermes-dec version mapping](https://github.com/P1sec/hermes-dec/blob/main/src/hermes_dec/parsers/hbc_bytecode_parser.py).
No app files, source reconstruction, credentials, or device identifiers are
included in this repository.

The observed stock application provisioning body builder constructs the
following fields:

| Field | Meaning |
| --- | --- |
| `ssid` | Target network name |
| `pass` | Target network password |
| `open` | Optional true flag for an open network |

The application passes that object to its JSON POST helper for `/provision`.
No gateway, static IP, DNS, proxy or custom flight API URL field is constructed
by that builder. The application's ordinary status handling reads an
`api_key` property after provisioning; the observed provisioning body does not
send that key. Its scope and authorization semantics are not established.
The `serverUrl` string references identified in the instruction walk concern
React Native/Expo code, rather than the observed provisioning builder.
This describes application behavior, not the set of all fields that the
device firmware might accept.

Identified local setup routes: `/.well-known/flightwall-info`, `/status`,
`/list-wifi`, `/provision`, `/disconnect`, `/disconnect-client`, and `/reset`.
Earlier physical tests showed at least a setup-only status response during
normal LAN operation. Do not infer undocumented routes or permissions from
the app's strings alone.

## Read-only device inventory

On an owner-authorized local network, use Python 3 (standard library only).
Substitute the device's private IPv4 address and **previously independently
verified** SHA-256 certificate fingerprint. Do not obtain a fingerprint from
an unverified network connection and immediately trust it.

```sh
python3 tools/flightwall_discovery.py DEVICE_PRIVATE_IP --fingerprint KNOWN_DEVICE_CERT_SHA256
```

The tool performs one GET per fixed path (root as negative control, identity,
status), with timeouts. It checks the self-signed certificate fingerprint
before sending requests. No credentials, POSTs, redirects, raw response values,
SSID lists or arbitrary endpoint scanning. Add `--scan-wifi` only during an
explicitly authorized setup-mode experiment to request the stock Wi-Fi scan;
the scan can temporarily use the device radio. Reports list only recognized
schema field names/types and unknown field counts. An absent field does not
establish that a configuration capability is unsupported.

Start in the existing configured-device state; the setup service may be
unavailable until the app connects. Later repeat on the temporary device
setup network only if explicitly requested and with a restoration plan.
A factory reset may change certificate identity; verify the new fingerprint
independently rather than bypassing the pin. Do not post raw API responses.

## Next decision gate

1. Compare the configured and setup mode inventory. If the device exposes a
   supported custom networking capability, validate it locally and reversibly.
2. If none is established, prioritize explicitly authorized device-specific
   router routing or DHCP configuration. A LAN container cannot direct traffic
   that never passes through it. Research is not a promise of universal
   compatibility or a one-click setup.
3. Keep vendor HTTPS, updates, normal flight tracking and existing app usage
   intact. Do not probe private cloud API endpoints or bypass access controls.
4. Before shipping a new architecture, verify both idle and active traffic,
   power cycles, controller/host failure, explicit restoration and absence of
   any effect on other devices. Keep the currently supported isolated gateway
   deployment unchanged until the alternative passes.

Run the isolated unit tests with:

```sh
python3 -m unittest discover -s tools -p test_flightwall_discovery.py
```
