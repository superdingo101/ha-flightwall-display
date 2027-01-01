# Security policy

This is an early-release project, not a general-purpose network service. It is intended for local display hardware owned by the user and explicitly authorized network configurations.

## Reporting vulnerabilities

If GitHub private vulnerability reporting is enabled, use the repository's Security tab. Otherwise, open an issue asking for a secure reporting channel without including sensitive details. Do not post exploit material, credentials, private network captures or personal data in public issues.

## Design boundaries

- No changes to vendor firmware or circumvention of account, subscription or device access controls.
- No broad system or network administration permissions for Home Assistant.
- No unapproved traffic interception or persistent changes to unrelated hosts.
- A local bridge must restrict access and never send Home Assistant secrets or message content to third-party services.
- Treat device traffic and bridge inputs as untrusted. Enforce input bounds and timeouts.
- Use synthetic test fixtures. Never commit private captures, keys, tokens, exact home coordinates, or device identifiers.

## Deployment and reporting scope

Use matching published companion and HA releases; report vulnerabilities against the latest published release. Historical candidates and laboratory snapshots are not intended for new installations. No guaranteed support or response timeline is offered.

The authenticated HA control API uses verified HTTPS on a private LAN in the supported deployment. The device-facing HTTP channel is plaintext and uses enrolled IPv4 peer filtering, not cryptographic device authentication. Keep it on the trusted dedicated ingress, and avoid sensitive content. Do not expose either listener to the internet. Obtain the public CA directly from the bridge administrator; never share the token, CA signing key, or HA private identity. Docker administrators are trusted. See [installation](docs/compose-install.md) and [CA trust boundaries](docs/automatic-ca-rotation.md).
