# Security policy

This project is experimental. It is intended for local display hardware owned by the user and explicitly authorized network configurations.

## Reporting vulnerabilities

If GitHub private vulnerability reporting is enabled, use the repository's Security tab. Otherwise, open an issue asking for a secure reporting channel without including sensitive details. Do not post exploit material, credentials, private network captures or personal data in public issues.

## Design boundaries

- No changes to vendor firmware or circumvention of account, subscription or device access controls.
- No broad system or network administration permissions for Home Assistant.
- No unapproved traffic interception or persistent changes to unrelated hosts.
- A local bridge must restrict access and never send Home Assistant secrets or message content to third-party services.
- Treat device traffic and bridge inputs as untrusted. Enforce input bounds and timeouts.
- Use synthetic test fixtures. Never commit private captures, keys, tokens, exact home coordinates, or device identifiers.

There is currently no released version receiving security support.
