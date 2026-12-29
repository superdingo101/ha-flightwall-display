# Compose-native companion (development candidate)

This replaces the RC1 host-installer design. **Not yet an accepted permanent deployment.** The existing v0.1.0-rc.1 tag does not contain the certificate service. Wait for a reviewed matching candidate release; do not run these instructions against RC1. No host Python installer, systemd units, Docker socket mounts, runtime pip installs or local image builds are required.

## Requirements

- Rootful Docker Engine and Docker Compose on a Linux IPv4 gateway with nftables support, not necessarily the Home Assistant machine. Initial supported platforms are arm64 and amd64.
- The display must already use the gateway for its ordinary network traffic, on a dedicated ingress interface with a fixed/reserved IPv4 address. The gateway also has a separate private LAN address reachable by HA. This Compose project does not set up Wi-Fi, DHCP, IP forwarding, firewall permissions or a VPN. Do not expose the control listener to the internet. Existing gateway firewall policies must permit the intended local traffic.
- One enrolled display and routing controller per gateway. Stop legacy trials, verify their cleanup, and keep their credentials for rollback. Do not run two controllers together. Docker administrators (and containers with equivalent host access) are trusted; do not share secret volumes with other services.

## Install

From the matching reviewed release, put `compose.yaml` and `.env.example` in one directory of your choosing. Copy `.env.example` to `.env`. Set the release tag, dedicated interface, display IP, ingress gateway IP, and control LAN IP. The optional display label and ports default to safe local values; use a reserved address for each endpoint. The label is used on first enrollment. The topology is stored with the enrollment; changing it is not an ordinary image upgrade and is deliberately rejected until an explicit migration procedure exists.

```sh
cp .env.example .env
# Edit .env before starting.
docker compose up -d
docker compose ps
```

Use `sudo docker compose` if your account requires it. On first boot certificate initialization may take a few seconds. Compose uses three version-matched prebuilt images, a private CA and server certificate and randomly generated token, all stored in named volumes. The bridge starts after initialization. The routing controller validates the dedicated ingress and separate LAN, and installs only its own inert table until a valid message is active. During idle messages are not proxied through the bridge; the device communicates directly with the vendor. New matching connections return to the native route after clear, expiry or controller/control failure. The five-second kernel lease expires even if the controller is killed; existing connections may take longer to finish. No vendor data is retained.

### Home Assistant setup

Install the matching custom integration in test HA first. Add the integration using `https://GATEWAY_CONTROL_IP:18081` (or configured port), the enrollment token, and the local CA PEM. Retrieve them locally on the gateway:

```sh
docker compose exec -T bridge cat /config/ca.pem
docker compose exec -T bridge cat /config/token
```

The second command prints a private credential to your terminal; do not post it in an issue, transcript or screenshot. Paste only the public CA certificate into the CA field, not a signing key or server key. Do not disable TLS verification. If migrating from RC1, update the existing test enrollment's trusted CA if it still trusts the old lab CA, keeping its token and device ID.

## Operation

```sh
docker compose logs --tail=50
docker compose restart
docker compose down
```

All three services use `unless-stopped`. The controller's kernel lease is independent of Docker restart behavior; the bridge always starts idle after restart, with stable enrollment. `down` removes the service containers but keeps all four volumes. Before upgrades, stop the project, take a protected backup of all four named volumes and the matching Compose/environment files, change the version tag, then:

```sh
docker compose pull
docker compose up -d
```

Do not use `latest`, mix release versions, or use `down -v` for ordinary maintenance. Volume deletion destroys credentials/CA and the durable routing ownership record. If an abrupt stop left an inert table, restart with the same ownership volume, let the controller reclaim its table, and stop cleanly before considering destructive removal. Never flush unrelated nftables rules. Destructive reset/CA rotation and changed-network migration are separate acceptance work, not implemented by these commands.

## Certificate maintenance

The network-disabled certificate service owns the CA signing key in its own volume, which neither the unprivileged bridge nor the routing controller mounts. Bridge and routing only receive their required read-only configuration and the public CA. Only the routing container has NET_ADMIN in the host network namespace; the certificate service has limited file-management capabilities. There is no host filesystem bind by default. The certificate service periodically checks and generates a new 365-day server leaf when fewer than 30 days remain (hourly checks). The initial CA lasts five years; the CA is never silently rotated. A warning begins at 400 days remaining, and renewal requires enough CA lifetime to cover a fresh leaf. CA rotation and HA trust update require a dedicated explicit procedure before that deadline; no internet or ACME service is needed.

The new leaf is verified locally for the signing chain, IP and matching key, then atomically published in the same volume. The bridge independently verifies the new generation on TLS handshakes and retains its last valid context if validation fails. There is no automatic live HTTPS rollback by the offline certificate service; actual hot reload, active-message continuity and recovery need acceptance evidence. When directed to test early renewal:

```sh
docker compose exec -T certificates python -m compose_pki --once --force-renew
```

Check HA's certificate diagnostic and continued authenticated connection afterward. No CA change or service restart is intended. On failure inspect `docker compose logs certificates` (sanitized), and use protected volume backups, not credential deletion.

## RC1 staged migration (only for existing testers)

Fresh installations do not need this. With the old lab and RC1 trial stopped and their native routing restored, keep `/var/lib/flightwall-display` intact. Use the new, empty Compose project volumes, matching RC1 network values in `.env`, and a reviewed release with migration support. Import from the verified RC1 staged directory read-only **before** starting the project:

```sh
docker compose run --rm --no-deps -v /var/lib/flightwall-display:/migration:ro certificates --once --import-staged /migration
docker compose up -d
```

This transfers the display ID, token and CA key/certificate without modifying the old files; it generates a fresh leaf under that same CA. The staged source must match the fixed RC1 layout and have no existing routing owner ID. The import refuses an already initialized installation. The older lab container and RC1 installer are not automatically removed or started. Normal installations never use the migration mount.

## Acceptance gates

1. Fresh pull-only Compose first boot, private volumes, ready state and clean startup with no messages.
2. Imported RC1 CA and enrollment, test HA trust and action delivery. Native flight poll recovery after clear and expiry, and physical screen verification.
3. Stop, restart, bridge crash, controller crash, DNS/control outage and recovery; prove native routing and short kernel expiry even under abrupt termination. Validate unrelated network isolation and exact table recovery.
4. Force leaf renewal during active message; verify the same CA, HA authenticated reconnection, unchanged active revision and original deadline; test downtime/reboot recovery and cleanup. A real gateway reboot requires explicit owner authorization, local access/recovery plan.
5. Verify volume backup/restore, CA rotation, coordinated upgrades and rollback, longer soak and clean removal. Do not deploy to production HA or publish a stable release until these gates pass.

Earlier bounded lab and RC1 results remain evidence for the underlying transport, not proof of the new permanent Compose lifecycle. The host installer remains in the repository only for historical bounded tests and RC1 compatibility; it is not part of a normal installation.
