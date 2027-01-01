# Changelog

## v0.2.0

Use the matching release of the Home Assistant integration and all three Compose companion images. See the [upgrade guide](docs/compose-install.md#upgrade-from-v010-or-v020-rc1).

### New features

- Optional nonblank message headings (1–14 ASCII letters, digits or spaces); the default remains `HOME ASSISTANT`.
- A message remains eligible for a first successful device response for up to two minutes after its requested duration. Clear and replacement cancel pending delivery. This is bounded delivery eligibility, not a screen-rendering guarantee or a queue of offline messages.
- Automatic background local CA rotation with coordinated, authenticated Home Assistant and routing-controller trust handoff. Server leaf renewal continues to be automatic.
- Certificate expiration and TLS-health diagnostics, including HA registration and CA trust alignment; clearer handling of hostname-resolution failures.

### Compatibility and verification

The owner upgraded an existing v0.1.0 installation to v0.2.0-rc.1 on an arm64 gateway without re-enrolling HA, and verified custom heading, case conversion, late first-poll delivery, cancellation of a pending message, return to normal flights, and background HA CA registration/trust alignment. Full CA transition and pre-rotation published-image rollback were exercised in isolated CI on amd64 and arm64. The live CA was not forced to rotate and rollback was not performed on the physical installation. The candidate HA integration was used throughout the isolated rollback rehearsal.

- Requires the existing dedicated Linux IPv4 gateway topology, a FlightWall Mini with the [tested No Logo layout](docs/compose-install.md#prepare-the-display) and a compatible HA installation. A shared home Wi-Fi alone is not sufficient.
- One display and one enrolled HA instance per gateway; no arbitrary layouts, live-flight message mixing, custom graphics or guaranteed physical rendering.
- Downgrade after CA rotation starts is not supported. Preserve the Compose volumes and HA configuration together. Users manage their own backups.

For current installation scope and verified HA versions, consult the compatibility table; Marketplace catalog admission has not been established. See [compatibility](docs/compatibility.md), [automatic CA rotation](docs/automatic-ca-rotation.md) and [release acceptance evidence](docs/development-status.md).

## v0.1.0

Initial release: authenticated local HA messages with two text lines, case normalization, replacement, expiry and clear; scoped on-demand routing with native-flight fallback; pull-only three-container Compose companion and automatic server leaf renewal. See the [v0.1.0 release](https://github.com/superdingo101/ha-flightwall-display/releases/tag/v0.1.0).
