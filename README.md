# FlightWall Display

<img src="custom_components/flightwall_display/brand/icon.png" alt="FlightWall Display project icon" width="96">

An unofficial, independent Home Assistant integration under development for repurposing TheFlightWall LED displays as local smart-home information displays, without opening the enclosure or changing the original firmware.

> **Experimental development repository — not ready to install.** No working Home Assistant integration or supported installation procedure has been released yet.

## Proof of concept

On a personally owned FlightWall Mini, a short-lived, isolated local network test delivered a modified flight data response to the stock firmware. The replacement callsign `HATEST` appeared on the physical display. The temporary network redirect was designed to be reversible.

This establishes control of one displayed text field. It does **not** establish arbitrary text layout, pixel control, all firmware compatibility, or an officially supported device API.

## Project goals

- Install as a custom integration through Home Assistant Marketplace, and support older HACS installations where verified.
- Configure a locally reachable display bridge through a Home Assistant config flow.
- Expose automation actions and entities for supported messages, status and display modes.
- Display useful local information such as weather, sensor states, household schedules and notifications.
- Preserve normal aircraft tracking as an opt-in mode where practical.
- Keep message delivery local, with no requirement to expose Home Assistant to the internet or provide Home Assistant credentials to the device.

Only the FlightWall Mini has been used in the initial proof of concept. Other models and firmware versions are unverified.

## Architecture

The planned integration will communicate with a small, separately configured local bridge. The bridge will provide the device-facing response on an explicitly authorized network path. Home Assistant itself will not modify firewalls, DNS, Wi-Fi profiles or firmware.

A standard Marketplace download alone cannot configure the underlying network routing. The exact production setup and recovery procedure are part of the research roadmap.

See the [detailed implementation and release roadmap](docs/roadmap.md), [pinned milestone tracker (#2)](https://github.com/superdingo101/ha-flightwall-display/issues/2), and [security policy](SECURITY.md). Hardware characterization is tracked in [#1](https://github.com/superdingo101/ha-flightwall-display/issues/1).

## Development

The initial package contains metadata and a non-functional integration stub. Run the lightweight repository tests with:

```sh
python -m unittest discover -s tests -v
```

Full Home Assistant runtime tests, compatibility claims and installation instructions will be added only after implementation and real-device validation.

## License and independence

The original code and documentation in this repository are provided under the [MIT license](LICENSE). No vendor firmware, application, credentials, private packet captures or proprietary assets are distributed.

This project is not affiliated with, endorsed by, or supported by TheFlightWall or Home Assistant. Product names identify compatibility targets. The integration depends on observed device behavior, which may change with firmware updates.
