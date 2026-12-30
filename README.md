# FlightWall Display

Show Home Assistant messages on your FlightWall Mini while keeping its normal flight display. Use it to share a garage-door reminder, announce that dinner is ready, or display a short message from an automation.

FlightWall Display is an independent Home Assistant integration. It works with the display's existing firmware—there's no need to open the enclosure.

> See [releases](https://github.com/superdingo101/ha-flightwall-display/releases) for downloads and release notes.

## Features

- **Show a message** from Home Assistant's Actions screen, a script, or an automation.
- **Replace or clear a message**, or let it expire automatically.
- **Return to flights** when no Home Assistant message is active.
- **See connection and message status** in Home Assistant.

Messages have a fixed `HOME ASSISTANT` heading and up to two lines of your text. Each line supports up to 20 ASCII letters, numbers, and spaces; lowercase letters are converted to uppercase. The duration can be set from 10 seconds to one hour.

## What you need

- A **FlightWall Mini** using the stock **No Logo** layout, and Home Assistant.
- A Linux gateway that the FlightWall already uses to connect to the internet. It needs Docker Compose, nftables, a dedicated device-facing interface, and a private network address reachable by Home Assistant.
- Access to configure that gateway and its network. Installing the Home Assistant integration alone does not set up the FlightWall's network connection.

The companion runs on the gateway using prebuilt Docker images. When a message is active, it temporarily supplies the message to the display; when idle, the FlightWall connects to its usual flight service.

## Installation

1. **Install the companion** on your gateway using the [Compose installation guide](docs/compose-install.md).
2. **Install the Home Assistant integration** from the same release: copy `custom_components/flightwall_display` into your Home Assistant configuration's `custom_components` directory, then restart Home Assistant.
3. In Home Assistant, open **Settings → Devices & services**, add **FlightWall Display**, and enter the bridge URL, credential, and public CA certificate from the installation guide.

## Show a message

In Home Assistant, open **Developer Tools → Actions** and choose **FlightWall Display: Show local message**. Select your display, enter one or two lines, and choose how long the message should remain active. Use **Clear local message** to remove it early.

You can also call these actions from your own automations and scripts—for example, when a door opens or a calendar event is about to begin. See [using Home Assistant states in messages](docs/ha-templates.md) for a complete automation example.

## Good to know

- Messages temporarily replace flights; they are not overlaid on or interspersed with flight information.
- The timer starts when the message is accepted. If no display poll has received it by expiry, the bridge waits up to two additional minutes for a poll; clear or replacement takes effect immediately. A successful response does not confirm the screen rendered it, and an offline display may miss the message.
- One display and controller are supported per gateway. Other FlightWall models and firmware versions have not been verified.
- Keep the bridge credential and private CA key secret. Docker volumes hold the enrollment and certificate data; ordinary `docker compose down` preserves them, while `down -v` deletes them.
- Server certificates renew automatically. A supported CA rotation procedure is not yet available; see [certificate maintenance](docs/compose-install.md#certificate-maintenance).

## Help and information

[Installation and operation](docs/compose-install.md) · [Compatibility](docs/compatibility.md) · [Report a problem](https://github.com/superdingo101/ha-flightwall-display/issues) · [Security](SECURITY.md) · [Development roadmap](docs/roadmap.md)

This project is not affiliated with or endorsed by TheFlightWall or Home Assistant. Licensed under the [MIT License](LICENSE).
