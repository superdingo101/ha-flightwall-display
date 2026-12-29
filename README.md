# FlightWall Display

An unofficial Home Assistant custom integration that displays local messages on a FlightWall Mini without modifying its firmware.

> **Early access:** [v0.1.0-rc.2](https://github.com/superdingo101/ha-flightwall-display/releases/tag/v0.1.0-rc.2) is a prerelease, not a stable release. Setup requires an existing dedicated Linux gateway and network administration; installing the HA integration alone is not sufficient. See [installation](docs/compose-install.md).

## What it does

- Show a Home Assistant message with one required and one optional line, each up to 20 ASCII letters, digits or spaces. Lowercase is converted to uppercase.
- Clear or replace an active message, or let it expire. Duration is 10–3,600 seconds (default 60).
- Return the display to its ordinary flight service when idle. Messages temporarily replace flight responses; they are not interspersed with or overlaid on live flights.
- Expose message state and connection diagnostics in Home Assistant. A successful action or device poll does **not** confirm that the physical screen rendered the message.

The owner has tested messages, replacement, clear, expiry, flight recovery, fresh setup, a graceful restart and forced server-certificate renewal on a FlightWall Mini. See [test evidence and outstanding work](docs/development-status.md). Other models and firmware versions are unverified.

## Requirements

- A supported Home Assistant installation and a FlightWall Mini using the tested stock No Logo layout.
- A Linux IPv4 gateway through which the display already connects, with a dedicated device-facing interface, reserved display address, separate private LAN address reachable by HA, rootful Docker Compose and nftables. The companion does not configure Wi-Fi, DHCP, IP forwarding or the firewall.
- The gateway must remain running for local messages. The controller temporarily diverts narrowly scoped device requests only while a message is active. When idle, requests go directly to the vendor.
- Control access must remain on a private network. Keep the bridge credential and private CA key secret.

## Install

1. Follow the [Compose installation guide](docs/compose-install.md) on the gateway. It uses version-matched prebuilt images from GitHub Container Registry and persistent Docker volumes; no local image build is needed.
2. Install the matching release of this custom integration in Home Assistant. For manual installation, copy the release's `custom_components/flightwall_display` directory into `<config>/custom_components/flightwall_display`, then restart Home Assistant. Add **FlightWall Display** under **Settings → Devices & services**. Custom-repository installation through HACS/Marketplace has not yet been independently accepted; do not assume catalog listing.
3. Enter the bridge's private HTTPS URL, credential and public CA certificate as described in the guide. Use the action **FlightWall Display: Show local message** from Developer Tools or an automation; choose the enrolled device and enter the text and duration. Use **Clear local message** to clear it.

Message lifetime starts when accepted, not when the device displays it. An offline device or a missed poll can mean a short message is never shown. A delivery-poll guarantee is [planned](https://github.com/superdingo101/ha-flightwall-display/issues/2), not implemented in rc.2.

## Limitations and maintenance

- One enrolled display and controller per gateway. The project does not automatically configure the display's network path; compatible network topology and firewall policy are your responsibility.
- Local messages use a fixed `HOME ASSISTANT` heading and two text rows. Graphics, colors, layout switching, automatic flight/message rotation and hybrid overlays are not implemented.
- Live routing depends on vendor hostname resolution. If control or resolution fails, new connections fall back to normal routing; occasional hostname-scope warnings were observed during testing. Delivery and physical display are not guaranteed.
- TLS server certificates renew automatically under a locally generated CA. The CA expires after five years; a tested CA rotation procedure is not yet available. See [certificate maintenance](docs/compose-install.md#certificate-maintenance).
- Docker volumes contain credentials, private CA material and routing ownership state. Protect any backups you make. Ordinary `docker compose down` preserves the volumes; `down -v` destroys them. Version upgrade and rollback are not yet physically verified.
- Initial setup, reboot recovery, long-term operation and compatibility outside the tested environment remain limited; see [status](docs/development-status.md).

## More information

[Installation and operation](docs/compose-install.md) · [Roadmap](docs/roadmap.md) · [Report an issue](https://github.com/superdingo101/ha-flightwall-display/issues) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

This independent project is not affiliated with or endorsed by TheFlightWall or Home Assistant. Distributed under the [MIT license](LICENSE).
