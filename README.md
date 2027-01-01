# FlightWall Display

Show Home Assistant messages on your FlightWall Mini while keeping its normal flight display. Use it to share a garage-door reminder, announce that dinner is ready, or display a short message from an automation.

FlightWall Display is an independent Home Assistant integration. It works with the display's existing firmware—there's no need to open the enclosure.

> Documentation for **v0.2.0**. Install only from [published releases](https://github.com/superdingo101/ha-flightwall-display/releases), not the development branch. See [what's new](CHANGELOG.md).

## Features

- **Show a message** from Home Assistant's Actions screen, a script, or an automation.
- **Replace or clear a message**, or let it expire automatically.
- **Return to flights** when no Home Assistant message is active.
- **Customize the message heading**, or keep the default `HOME ASSISTANT`.
- **See message and certificate health** in Home Assistant; local certificates are maintained automatically.

Use a nonblank heading of 1–14 characters (optional) and a nonblank first line of 1–20 characters. The second line is optional, up to 20 characters. Use ASCII letters, numbers and spaces; lowercase is converted to uppercase. Duration is 10–3600 seconds (default 60).

## What you need

- A **FlightWall Mini** using the stock **No Logo** layout with [these exact slot settings](docs/compose-install.md#prepare-the-display), and Home Assistant.
- A Linux gateway that the FlightWall already uses to connect to the internet. It needs Docker Compose, nftables, a dedicated device-facing interface, and a private network address reachable by Home Assistant.
- Access to configure that gateway and its network. Installing the Home Assistant integration alone does not set up the FlightWall's network connection.

The companion runs on the gateway using prebuilt Docker images. When a message is active, it temporarily supplies the message to the display; when idle, the FlightWall connects to its usual flight service.

## Installation

1. **Install the companion** on your gateway using the [Compose installation guide](docs/compose-install.md).
2. **Install the Home Assistant integration** from the same release: copy `custom_components/flightwall_display` into your Home Assistant configuration's `custom_components` directory, then restart Home Assistant.
3. In Home Assistant, open **Settings → Devices & services**, add **FlightWall Display**, and enter the bridge URL, credential, and public CA certificate from the installation guide.

The tested installation method is manual, from matching release files. Marketplace catalog listing and installation through Marketplace/HACS are not established by the v0.2.0 acceptance evidence.

## Show a message

In Home Assistant, open **Developer Tools → Actions** and choose **FlightWall Display: Show local message**. These are administrator actions. Select your display, enter one or two lines and an optional heading, and choose the message duration. Use **Clear local message** to remove it early.

You can also call these actions from your own automations and scripts—for example, when a door opens or a calendar event is about to begin. See [using Home Assistant states in messages](docs/ha-templates.md) for a complete automation example.

## Good to know

- Messages temporarily replace flights; they are not overlaid on or interspersed with flight information.
- The timer starts when the message is accepted. If it has not yet been served to the display when the timer expires, it remains eligible for up to two additional minutes. Clear or replacement cancels pending delivery immediately. A served response does not confirm the screen rendered it.
- The stock No Logo settings also affect normal flight screens; the integration does not automatically switch or restore layouts. One display, enrolled HA instance and controller are supported per gateway. Other FlightWall models and firmware versions have not been verified.
- The device-facing message connection is plaintext HTTP on the trusted isolated device network; do not use it for sensitive information. Keep the bridge credential and private CA key secret. Docker volumes hold the enrollment and certificate data; ordinary `docker compose down` preserves them, while `down -v` deletes them.
- The local CA and server certificate are maintained automatically with a matching companion and HA integration. See [certificate maintenance](docs/compose-install.md#certificate-maintenance).
- Being on the same home Wi-Fi is not sufficient: the display's network traffic must pass through a compatible gateway. Ordinary home-network support is [under investigation](https://github.com/superdingo101/ha-flightwall-display/issues/39).

## Help and information

[Installation and operation](docs/compose-install.md) · [Compatibility](docs/compatibility.md) · [Report a problem](https://github.com/superdingo101/ha-flightwall-display/issues) · [Security](SECURITY.md) · [Development roadmap](docs/roadmap.md)

This project is not affiliated with or endorsed by TheFlightWall or Home Assistant. Licensed under the [MIT License](LICENSE).
