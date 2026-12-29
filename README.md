# FlightWall Display

<img src="custom_components/flightwall_display/brand/icon.png" alt="FlightWall Display project icon" width="96">

An unofficial, independent Home Assistant integration under development for repurposing TheFlightWall LED displays as local smart-home information displays, without opening the enclosure or changing the original firmware.

> **Experimental development repository — not ready to install.** The laboratory alpha has completed bounded message and network recovery tests; a Compose-native companion is under development and awaits physical acceptance. No supported permanent installation or release is available. See [development status and evidence](docs/development-status.md).

## Proof of concept

On a personally owned FlightWall Mini, a short-lived, isolated local network test delivered a modified flight data response to the stock firmware. The replacement callsign `HATEST` appeared on the physical display. The temporary network redirect was designed to be reversible.

Later owner tests verified the fixed three-line Home Assistant profile, message replacement, two full 20-character rows, blank optional row, clear, expiry and scoped return to the stock flight service. Bounded network recovery experiments were also successful. These do **not** establish arbitrary text layout, pixel control, all firmware compatibility, or an officially supported device API.

## Project goals

- Install as a custom integration through Home Assistant Marketplace, and support older HACS installations where verified.
- Configure a locally reachable display bridge through a Home Assistant config flow.
- Expose automation actions and entities for supported messages, status and display modes.
- Display useful local information such as weather, sensor states, household schedules and notifications.
- Preserve native aircraft tracking while idle; temporarily show authorized local messages on demand.
- Keep message delivery local, with no requirement to expose Home Assistant to the internet or provide Home Assistant credentials to the device.

Only the FlightWall Mini has been used in the initial proof of concept. Other models and firmware versions are unverified.

## Architecture

The laboratory integration communicates with a small, separately configured local bridge through an authenticated control API. The bridge serves independently authored local messages or an empty response on a separate device listener. A separate gateway controller uses short, narrowly scoped kernel leases to divert the enrolled display's matching flight requests only while a message is active. Native routing resumes for new connections after clear, expiry or controller/bridge failure. Home Assistant itself will not modify firewalls, DNS, Wi-Fi profiles or firmware. No vendor forwarding, live-flight mixing, or automatic layout switching is implemented.

A standard Marketplace download alone cannot configure the underlying network routing. The planned primary companion installation is pull-only Docker Compose using tagged GitHub Container Registry images. The [Compose-native deployment design and candidate instructions](docs/compose-install.md) use standard Docker lifecycle commands, managed volumes and an offline certificate service. The earlier [bounded trial and host-side installer](docs/companion-packaging.md) are historical RC1 tooling, not the new installation path. Permanent installation, reboot, upgrades and removal remain acceptance gates.

See the [detailed implementation and release roadmap](docs/roadmap.md), [pinned milestone tracker (#2)](https://github.com/superdingo101/ha-flightwall-display/issues/2), and [security policy](SECURITY.md). Hardware characterization is tracked in [#1](https://github.com/superdingo101/ha-flightwall-display/issues/1).

## Development

Run the lightweight repository tests with:

```sh
python -m unittest discover -s tests -v
```

The draft bridge and Home Assistant runtime tests, supported lab profile, and outstanding physical acceptance gates are described in [the lab acceptance checklist](docs/lab-acceptance.md). Automated tests use loopback or isolated Linux networks and invented data. Earlier bounded physical acceptance is recorded in [development status](docs/development-status.md); physical acceptance of the standard Compose installation is still pending.

## License and independence

The original code and documentation in this repository are provided under the [MIT license](LICENSE). No vendor firmware, application, credentials, private packet captures or proprietary assets are distributed.

This project is not affiliated with, endorsed by, or supported by TheFlightWall or Home Assistant. Product names identify compatibility targets. The integration depends on observed device behavior, which may change with firmware updates.

