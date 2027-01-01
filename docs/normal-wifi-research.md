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
schema field names/types, unknown field counts and list counts; the Wi-Fi scan
allows 30 seconds. The nested configuration schema uses a fixed label allowlist
and never prints list contents or scalar values. An absent field does not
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

## Owner physical validation (2026-12-30)

Stock Mini, firmware previously recorded as 4.2.6, app 5.2.0:

| Device state | Result |
| --- | --- |
| Configured, app disconnected | Local HTTPS unavailable in sampled requests |
| Configured, app directly connected | TCP 443 open six times; identity and status return HTTP 403 with setup-only error |
| Setup AP, phone initially preferred another network | Transport unavailable |
| Setup AP, phone airplane mode with Wi-Fi enabled | Pinned HTTPS succeeded; identity and status HTTP 200 |
| Setup AP, stock GET Wi-Fi scan with 30-second timeout | HTTP 200; network list returned |
| Setup AP, local GET configuration routes referenced by app | Both `/configuration` and `/v3/configuration` returned HTTP 404 |

Status includes a nested `configuration` object. Its observed schema has
`display_config`, `request_config`, and a version field. The display schema
includes brightness, border settings, clock/date/time zone controls, display
rotation/duration, layout templates and per-slot overrides, and metric unit
choices. Request fields include aircraft filters, radius and tracked flight
configuration; do not publish their values. No custom gateway, DNS, proxy or
flight-server address was observed. The device returned an API key field,
but its value was not disclosed or used. Analysis identified configuration
client references that use an API key; no cloud requests were made or
authorized by these tests.

A local read of the configuration schema is **not** proof of a local write
API. The observed 404s only establish that the tested GET requests did not
locate these routes in the tested setup state. Do not attempt to bypass
setup restrictions or infer write support. This closes the initial local
read-only discovery experiment, not the normal-Wi-Fi feature.

The next research gate is a device-specific authorized routing path on a normal
LAN (with a compatible router), or a per-device DHCP gateway where supported.
No blanket DNS redirection, broad routes to shared CDN addresses, competing
DHCP servers, or disruptive changes to the household network. Existing
hotspot functionality remains the tested fallback. A vendor-supported custom
endpoint or display API would provide a simpler router-independent path.

## v0.3.0 architecture decision gate

The [initial research decision in #39](https://github.com/superdingo101/ha-flightwall-display/issues/39#issuecomment-8274861582) compares device-specific routing options. Public vendor product and FAQ documentation did not establish a supported local custom endpoint; seek official confirmation rather than using private app credentials. The [Archer A6 v2 stock guide](https://www.tp-link.com/us/user-guides/Archer-A6%26C6_V2/chapter-12-customize-your-network-settings) documents global DHCP gateway, reservations and destination-based static routes, not the required per-device gateway override. The [dnsmasq manual](https://dnsmasq.org/docs/dnsmasq-man.html) documents tagged DHCP options and host-specific tags, a candidate mechanism on compatible administrator-managed DHCP infrastructure; it is not a validated FlightWall installation.

Two candidate paths are a Linux router already forwarding the device's traffic on ordinary Wi-Fi, or an explicitly assigned alternate gateway for only the display. A powered-off alternate gateway cannot forward traffic, even when the diversion lease itself fails open. Do not recommend household router firmware replacement, competing DHCP servers, or a global route change as a routine installation.

Before any physical trial, require isolated tests for shared-ingress MAC and IPv4 binding, mismatched peers, a second unaffected client, direct L2 ingress, explicit same-LAN control, idle/clear/expiry/failure, ordinary HTTPS and unrelated traffic, and exact ownership/cleanup. Retain all destination and independent lease restrictions. Document forwarding, reverse path and recovery dependencies. A topology migration must preserve enrollment, identity and CA trust; never hand-edit volume JSON. The current dedicated gateway topology stays supported. An owner trial requires compatible, single-client routing or DHCP policy and an approved recovery plan.

### Shared-ingress packet-scope laboratory

The first v0.3.0 experiment is deliberately **not an installer or new
supported topology**. The production configuration loader cannot select the
shared-ingress lab lease, and it is not copied into the routing image. The dedicated-access-point routing rules remain
unchanged.

The isolated CI harness constructs two Ethernet clients on one Linux bridge
and a separate upstream namespace reached through that bridge's gateway.
It assigns only invented endpoints, uses local stand-in servers, and makes
no vendor connections. It checks actual forwarding in addition to NAT:
both IPv4 and ingress Ethernet source MAC must match; the alternate peer,
a mismatched IP/MAC, unrelated targets, direct same-subnet traffic, and
actual certificate-verified HTTPS should remain unaffected. Control traffic
has a separate port; direct access to the plaintext listener is blocked,
even from the enrolled address. An input guard permits only the scoped
DNAT flow whose original TCP port is 80 and whose original destination is
still actively leased. The filter does not act as a general firewall or
replace the administrator's existing policy.

The same finite destination leases are used for target replacement, clear
(including an empty DNS snapshot), expiry and controller SIGKILL. The guard
remains after controller death; only the timed diversion expires. A shared
lease can cut off an existing diverted connection on expiry; as before,
native routing recovery is about **new** connections. The lab stops its
listener before removing the guard and checks that an unrelated table
survives. A MAC and IP pair is not authentication: impersonation by another
LAN peer capable of spoofing both is outside this proof.

No physical Wi-Fi or router acceptance is implied. A supported mode still
needs persistent ownership/restart reconciliation, an IPv4-only and
appropriately firewalled listener lifecycle (including other locally
assigned addresses and possible IPv6 exposure), verification of the actual
forward/reverse path and router behavior, safe migration and rollback
preserving enrollment and trust, and a scoped physical trial. The alternate
gateway itself must remain available for native forwarding.
