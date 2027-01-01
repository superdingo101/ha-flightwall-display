# Compatibility and reporting

FlightWall Display relies on observed stock-device behavior. The following evidence describes what has been tested; it is not a guarantee for other setups.

| Component | Evidence | Limits |
| --- | --- | --- |
| FlightWall Mini, firmware 4.2.6, app 5.2.0 | Owner physically observed the No Logo message layout and return to flights. | One device; firmware changes may alter behavior. Other models, firmware versions and layouts have not been verified. |
| Linux gateway, arm64, Docker Compose, dedicated Wi-Fi ingress | Owner physically tested fresh and migrated rc.2 installations, message lifecycle, restart, controller failure and forced leaf renewal. | Owner then tested the v0.1.0 → v0.2.0-rc.1 Compose upgrade, custom heading, lowercase, late first poll, pending cancellation, flight restoration and HA registration. Physical rollback and live CA rotation were not performed. Other gateway topologies remain unverified. The gateway and ingress must meet the [installation requirements](compose-install.md). |
| Disposable Home Assistant 2026.11.1 | Owner connected and sent actions to the physical display. | Physical display behavior on other HA versions is not established by this test. |
| Home Assistant entity template | On v0.1.0 the owner observed an HA toggle helper display ON, OFF, and ON, then expire and return to flights. | The HA version for this observation was not recorded. Other entity types and templates remain unverified. |
| Home Assistant 2026.7.4 and 2026.12.3 | Automated HA/loopback bridge tests in CI. | Automated tests do not verify a physical display. |
| Linux amd64 and arm64 images | CI builds both architectures and exercises automatic CA transition and published v0.1.0 → v0.2.0-rc.1 upgrade/rollback before rotation in isolated environments. | Physical acceptance so far is arm64 only. |

For v0.2.0 use matching companion and HA releases. Automated HA tests cover 2026.7.4 and 2026.12.3; these are tested versions rather than a guaranteed minimum/version range. Marketplace catalog admission and Marketplace/HACS installation acceptance are not established. Other version support is not established. The display's network traffic must pass through a compatible gateway for local messages. A Wi-Fi hotspot is one way to provide that path, not a claim that every other topology is supported. The companion does not configure Wi-Fi, routing, DHCP, forwarding or firewall policy for you.

## Reporting a result

When reporting a successful or unsuccessful setup, include the release version, FlightWall model and firmware, HA version, gateway operating system and architecture, Docker/Compose versions, a general description of the network topology, and what you expected and observed. Distinguish an HA action success from actually seeing the physical screen change.

Do not post credentials, CA private keys, raw traffic captures, public or private addresses, serial/device identifiers, household data or full configuration files. Sanitize logs before sharing them. Use the [issue tracker](https://github.com/superdingo101/ha-flightwall-display/issues) for non-sensitive reports and the [security policy](../SECURITY.md) for security issues.
