# Automatic local CA rotation

This page describes releases that include automatic CA rotation. FlightWall Display v0.1.0 does not include it; follow that release's [installation guide](compose-install.md) for its certificate behavior.

The Compose certificate service manages the local CA in the background. When its certificate approaches expiration, the service prepares a replacement, offers an overlapping trust bundle, and waits for Home Assistant and the routing controller to verify the intended transition. It switches the bridge certificate only after those checks. It then waits for both clients to confirm the new certificate before retiring the old CA. Home Assistant updates its saved bridge trust after verifying the new CA. Normal operation does not require a rotation command or a new certificate to be pasted into Home Assistant.

If Home Assistant or the routing controller is unavailable, the service retains the working trust and retries. A long outage that continues until the old certificate expires can still interrupt access. Native flight routing remains independent of Home Assistant message delivery. Certificate-service logs report rotation progress without printing credentials or private keys.

The integration's TLS health diagnostic includes `ha_rotation_identity`: `pending` means registration is waiting for the certificate service, `registered` means the existing identity matches, and `mismatch` means the saved HA identity does not match the pinned identity; `unavailable` means the required saved identity or overlapping trust could not be verified. Rotation cannot safely proceed in either case. A mismatch can occur after an HA configuration is lost or restored independently of the companion volumes. The service will not silently replace a previously registered identity. Resolve the underlying installation or restore the matching configuration rather than deleting credentials. Users manage their own backups.

## Trust and scope

On first registration, the bridge accepts the HA public identity over the existing authenticated HTTPS connection. The existing bridge token is shared with the routing controller, so anyone holding that token before the first registration could register another identity. Protect the token and the companion's named volumes. After registration the certificate service pins the identity and requires a fresh, signed HA acknowledgment and separate routing-controller evidence for the transition; the HA private key stays in HA's private storage. A signed acknowledgment confirms the integration's verified connection and saved trust, not a physical visual inspection of the display.

The default Compose project uses a dedicated shared exchange volume for bounded rotation messages. It contains public identity and transition information, not the CA signing key or HA private key. The certificate service remains network-isolated, the bridge does not mount the CA private-key volume, and only the routing service receives network administration capability. Docker administrators and containers with equivalent host access remain trusted.

Automatic rotation is intended for one enrolled Home Assistant instance using an explicit local CA. Manually configured multi-root trust is not automatically pruned. Install matching versions of the companion and integration; older versions do not participate in the handoff.
