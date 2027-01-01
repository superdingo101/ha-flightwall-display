# Install the Compose companion

These instructions apply to **v0.2.0**. The companion has been tested with a FlightWall Mini on one owner-managed gateway; other setups and firmware may behave differently. No host Python installer, systemd units, Docker socket mounts, runtime pip installs or local image builds are required. For v0.1.0 use that release's [installation guide](https://github.com/superdingo101/ha-flightwall-display/blob/v0.1.0/docs/compose-install.md).

## Requirements

- Rootful Docker Engine and Docker Compose on a Linux IPv4 gateway with nftables support, not necessarily the Home Assistant machine. Initial supported platforms are arm64 and amd64.
- The display must already use the gateway for its ordinary network traffic, on a dedicated ingress interface with a fixed/reserved IPv4 address. The gateway also has a separate private LAN address reachable by HA. This Compose project does not set up Wi-Fi, DHCP, IP forwarding, firewall permissions or a VPN. Do not expose the control listener to the internet. Existing gateway firewall policies must permit the intended local traffic.
- One enrolled display and routing controller per gateway. Stop legacy trials, verify their cleanup, and keep their credentials for rollback. Do not run two controllers together. Docker administrators (and containers with equivalent host access) are trusted; do not share secret volumes with other services.

## Prepare the display

In the stock FlightWall app, record the original layout and every slot setting before changing anything. Choose **No Logo** and configure:

| Row | Setting |
| --- | --- |
| 1 | Airline |
| 2 | Empty / Empty |
| 3 | Origin |
| 4 | Aircraft type |
| 5 | Empty / Empty |

The heading occupies row 1, with message lines in rows 3 and 4. The same layout applies to ordinary flights; restore your recorded settings manually if you stop using FlightWall Display. Wait for the stock app to finish configuration and confirm normal flights are working before installing the companion.

## Install

Download `compose.yaml` and `.env.example` from the matching [release tag](https://github.com/superdingo101/ha-flightwall-display/tree/v0.2.0) into one directory of your choosing. Copy `.env.example` to `.env`. Set the following values using your actual network settings. The addresses below are illustrative only; do not copy them blindly.

| Environment variable | Purpose / example |
| --- | --- |
| `FLIGHTWALL_VERSION` | `v0.2.0` (published release; never `latest`) |
| `FLIGHTWALL_INTERFACE` | Dedicated, up device-facing interface, e.g. `wlan0` |
| `FLIGHTWALL_DEVICE_IP` | Fixed/reserved display IPv4, e.g. `192.168.50.20` |
| `FLIGHTWALL_LISTENER_IP` | Gateway IPv4 on that interface, e.g. `192.168.50.1` |
| `FLIGHTWALL_CONTROL_IP` | Private gateway IPv4 on a different up interface and subnet, e.g. `192.168.1.10` |
| `FLIGHTWALL_LABEL` | Optional initial display label (default FlightWall) |
| `FLIGHTWALL_DEVICE_PORT` | Local HTTP listener (default 18080) |
| `FLIGHTWALL_CONTROL_PORT` | Local HTTPS control listener (default 18081) |

All addresses must be distinct; the display must be directly reachable through the dedicated ingress, and HA must reach the separate control address. Configure the network, address reservations, forwarding and firewall permissions yourself before proceeding. Stock flight operation must already work through this gateway. The label is used on first enrollment. The topology is stored with the enrollment; changing it is not an ordinary image upgrade and is deliberately rejected until an explicit migration procedure exists.

```sh
cp .env.example .env
# Edit .env before starting.
docker compose config --quiet
docker compose pull
docker compose up -d --no-build
docker compose ps
```

Use `sudo docker compose` if your account requires it. On first boot certificate initialization may take a few seconds. Compose uses three version-matched prebuilt images, a private CA and server certificate and randomly generated token, all stored in named volumes. The bridge starts after initialization. The routing controller validates the dedicated ingress and separate LAN, and installs only its own inert table until a valid message is active. When idle, flight requests are not proxied through the bridge; the device communicates directly with the vendor. New matching connections return to the native route after clear, expiry or controller/control failure. The five-second kernel lease expires even if the controller is killed; existing connections may take longer to finish. No vendor flight data is retained. The display HTTP listener is plaintext; restrict access to the trusted dedicated device network and avoid sensitive message contents.

### Home Assistant setup

Install the matching custom integration in Home Assistant from the published release: copy `custom_components/flightwall_display` from the release into your HA configuration's `custom_components` directory, then restart HA. Add **FlightWall Display** under **Settings → Devices & services**. Add the integration using `https://GATEWAY_CONTROL_IP:18081` (or configured port), the enrollment token, and the local CA PEM. Retrieve them locally on the gateway:

```sh
docker compose exec -T bridge cat /config/ca.pem
docker compose exec -T bridge cat /config/token
```

The second command prints a private credential to your terminal; do not post it in an issue, transcript or screenshot. Paste only the public CA certificate into the CA field, not a signing key or server key. Do not disable TLS verification. Keep the enrolled HA instance and companion on matching releases. After setup, the TLS health sensor should become Healthy, with attributes `ha_rotation_identity: registered` and `ha_bridge_ca_trust_aligned: true`. Registration runs automatically; allow time for initialization and HA refresh. See [automatic CA rotation](automatic-ca-rotation.md) if registration does not complete.

## Operation

Use **Developer Tools → Actions → FlightWall Display: Show local message** in HA to verify a short non-sensitive message, then clear it or let it expire. Confirm normal flights resume. A successful action or served poll is not a physical rendering acknowledgment. The desired-state sensor may show `delivery_pending` before the first served poll; an idle device normally has no recent bridge contact.


```sh
docker compose logs --tail=50
docker compose restart
docker compose down
```

All three services use `unless-stopped`. The controller's kernel lease is independent of Docker restart behavior; the bridge always starts idle after restart, with stable enrollment. Ordinary `down` removes containers but preserves the five named volumes (bridge-config, routing-config, routing-state, pki and rotation-exchange). Preserve the volumes, HA configuration and matching Compose/environment files; users manage their own backups. Protect credentials, CA private keys and HA private identity storage.

Do not use `latest`, mix release versions, or use `down -v` for ordinary maintenance. Volume deletion can destroy credentials, CA trust and durable routing ownership. If an abrupt stop leaves an inert table, restart with the same ownership volume, let the controller reclaim its table, and stop cleanly. Never flush unrelated nftables rules. Changing the enrolled network topology is not a supported image upgrade.

## Upgrade from v0.1.0 or v0.2.0-rc.1

Keep the existing project name, enrollment, network values and named volumes. Do not create a new project or re-enroll. Choose a time when no important message is active.

1. Preserve your existing Compose and environment files and your normal protected backups of the companion volumes and HA configuration. Confirm the current TLS connection is healthy. If CA rotation is already in progress on a candidate installation, let it finish before upgrading; do not downgrade or interrupt a transition deliberately.
2. Stop the old project cleanly with `docker compose stop routing bridge certificates`.
3. Replace `compose.yaml` with the one from the [v0.2.0 tag](https://github.com/superdingo101/ha-flightwall-display/tree/v0.2.0). Change only the release setting in the existing `.env` to `FLIGHTWALL_VERSION=v0.2.0`. The new Compose definition adds the rotation-exchange volume; changing the tag alone is insufficient when upgrading v0.1.0.
4. Start the prebuilt images:

   ```sh
   docker compose config --quiet
   docker compose pull
   docker compose up -d --no-build
   docker compose ps
   ```

5. Update the HA custom integration from the same release and restart HA. Retain the existing config entry and CA; do not create a second enrollment. Check the TLS health/registration attributes above, show a test message and verify normal flights resume.

When updating a current v0.2.0-rc.1 installation, leave its existing exchange volume intact. No manual CA replacement is needed. If the upgrade fails, inspect service status and sanitized logs. Stopping the routing service fails open to normal flight routing for new connections.

### Rollback boundaries

A published v0.1.0 → v0.2.0-rc.1 companion upgrade and rollback **before any CA rotation candidate was prepared** passed isolated CI on both supported architectures with the candidate HA integration retained throughout. This is not a tested HA integration downgrade or physical rollback. If a rollback is necessary before a rotation starts, stop the new containers cleanly, preserve all volumes including the exchange volume and HA identity, restore the exact previous Compose and environment files, and use the previous version's images. Do not delete certificates or credentials. Once rotation has started (including candidate preparation), or if its state is uncertain, do not downgrade: keep the matching HA and companion configuration and seek help with sanitized logs. An older version cannot participate in the trust handoff.

## Troubleshooting and stopping

- If the integration cannot connect, check `docker compose ps` and `docker compose logs --tail=50 certificates bridge routing`, verify the HA-facing address, TLS CA and credential, and allow the certificate initializer to complete. Do not turn off TLS verification.
- If a message does not appear, check the dedicated interface and IP reservation, the exact No Logo slots, routing logs, and whether the message remains pending. If stock flights are also unavailable, first diagnose the underlying gateway and internet connection. The fail-open routing lease cannot repair a failed gateway.
- To disable local diversion, clear the message when possible, then run `docker compose stop routing`. The lease expires within its five-second bound; existing connections and screen caching may delay recovery. To stop the companion completely, run `docker compose down` in the same project. Preserve all five volumes and the HA entry for future restart. Verify normal flights; restore the recorded stock layout manually if desired. Returning the display to a different Wi-Fi network is an owner-controlled stock-app operation, not a companion action.
- Do not remove the HA config entry, reset the display, or delete volumes as troubleshooting steps. Those operations may destroy enrollment/trust state. If permanently retiring the project, first restore and verify ordinary device operation, then use normal HA integration removal and manage the retained private data according to your backup and retention preferences.

## Hostname warnings

The routing controller resolves the vendor hostname and returns to ordinary flight routing if a lookup cannot be trusted. If its logs report an unavailable hostname scope, the next log line gives a sanitized category: `timeout`, `lookup failed`, `invalid result`, or `resolver unavailable`. The category helps narrow investigation; it does not by itself identify a cable, network, DNS provider, or device fault. No addresses or raw resolver output are logged.

To inspect recent events use `docker compose logs --since=1h routing`. A message may be delayed while hostname scope is unavailable. The controller retries; it does not fall back to an unvalidated destination.

## Certificate maintenance

The network-disabled certificate service owns the CA signing key in a volume that neither the bridge nor routing controller mounts. The default deployment uses a shared exchange volume for public transition data. Only the routing container receives NET_ADMIN in the host network namespace; the bridge runs unprivileged.

Server leaf renewal and local CA rotation operate in the background. When the CA approaches expiry, the certificate service prepares a candidate and waits for verified Home Assistant and routing-controller acknowledgments before switching the bridge certificate and retiring the old CA. There is no internet or ACME dependency and no routine user-facing rotation flow. Keep HA connected and the matching companion services running; an extended outage until certificate expiration can interrupt authenticated messaging. A healthy TLS connection alone is not proof of future rotation readiness: check that HA identity registration and CA trust alignment also succeed.

See [automatic local CA rotation](automatic-ca-rotation.md) for trust boundaries, registration, failure behavior and troubleshooting. Never delete keys or regenerate an enrollment simply because registration or renewal is delayed.

No forced rotation is required for ordinary operation. For version-specific maintenance or troubleshooting, inspect the sanitized certificate service logs:

```sh
docker compose logs --tail=50 certificates
```

## Legacy staged installations

If you are still running the original v0.1.0-rc.1 staged host installer, follow the [v0.1.0 migration guide](https://github.com/superdingo101/ha-flightwall-display/blob/v0.1.0/docs/compose-install.md#rc1-staged-migration-only-for-existing-testers) before moving to v0.2.0. Fresh installations and ordinary Compose upgrades do not need its temporary migration mount.

For tested configurations and limits see [compatibility](compatibility.md). For detailed release evidence see [development status](development-status.md).

