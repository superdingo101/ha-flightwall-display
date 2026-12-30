# Compatibility and reporting

FlightWall Display relies on observed stock-device behavior. The following evidence describes what has been tested; it is not a guarantee for other setups.

| Component | Evidence | Limits |
| --- | --- | --- |
| FlightWall Mini, firmware 4.2.6, app 5.2.0 | Owner physically observed the No Logo message layout and return to flights. | One device; firmware changes may alter behavior. Other models, firmware versions and layouts have not been verified. |
| Linux gateway, arm64, Docker Compose, dedicated Wi-Fi ingress | Owner physically tested fresh and migrated rc.2 installations, message lifecycle, restart, controller failure and forced leaf renewal. | The owner reported upgrading rc.2 to v0.1.0 and subsequently seeing messages and flights; installation output and image digests were not captured. Other gateway topologies remain unverified. The gateway and ingress must meet the [installation requirements](compose-install.md). |
| Disposable Home Assistant 2026.11.1 | Owner connected and sent actions to the physical display. | Physical display behavior on other HA versions is not established by this test. |
| Home Assistant entity template | On v0.1.0 the owner observed an HA toggle helper display ON, OFF, and ON, then expire and return to flights. | The HA version for this observation was not recorded. Other entity types and templates remain unverified. |
| Home Assistant 2026.7.4 and 2026.12.3 | Automated HA/loopback bridge tests in CI. | Automated tests do not verify a physical display. |
| Linux amd64 and arm64 images | CI builds and exercises both architectures in isolated environments. | Physical acceptance so far is arm64 only. |

The display's network traffic must pass through a compatible gateway for local messages. A Wi-Fi hotspot is one way to provide that path, not a claim that every other topology is supported. The companion does not configure Wi-Fi, routing, DHCP, forwarding or firewall policy for you.

## Reporting a result

When reporting a successful or unsuccessful setup, include the release version, FlightWall model and firmware, HA version, gateway operating system and architecture, Docker/Compose versions, a general description of the network topology, and what you expected and observed. Distinguish an HA action success from actually seeing the physical screen change.

Do not post credentials, CA private keys, raw traffic captures, public or private addresses, serial/device identifiers, household data or full configuration files. Sanitize logs before sharing them. Use the [issue tracker](https://github.com/superdingo101/ha-flightwall-display/issues) for non-sensitive reports and the [security policy](../SECURITY.md) for security issues.
