# Bounded hostname-mode physical acceptance (lab only)

Based on the successful static multi-address acceptance at
`96e52925b73290954dc21226440e670092618dfd`. The routing controller is
byte-for-byte the reviewed PR #8 controller at
`beb745b30df7d777a4b59e5d54838849643a0f4f`.

Owner-reported Backup acceptance, December 27, 2026:

- 12 resolver regression tests passed.
- Three live, ordinary hostname refreshes returned two public IPv4 addresses;
  the set was stable.
- Isolated kernel scoped diversion, idle restoration, unrelated
  client/target/port isolation, expiry and cleanup passed.
- Isolated kernel dynamic scope replacement, DNS-loss clearing, expiry and
  cleanup passed. Physical routing stayed unchanged.

The next owner-run lab experiment uses `--hostname-test` on the previously
accepted launcher, with the same enrolled device, ingress, local bridge,
authenticated HTTPS control, short kernel leases and independent rollback.
It sends two labeled synthetic messages and checks native API traffic before
a message, after explicit clear, after TTL expiry, and after verified cleanup.
It uses runtime resolution of only the authorized vendor hostname rather than
a frozen routing destination list. The diagnostic counters remain restricted
to the independently preflight-verified address set. A DNS change or a lookup
outage can make this particular finite acceptance run inconclusive; a stable
set is sufficient to test live runtime refresh, not real-world DNS failover.
Sanitized lookup summaries count successful controller lookups and lookups
while the controller reported active diversion. No DNS manipulation, vendor
HTTP forwarding, production HA changes, credential or payload logging, or
persistent network configuration changes are part of this test.

Do not merge this lab branch into the production integration. Do not claim
visual rendering from delivery telemetry. Continue to separately verify
controller/bridge crash, HA restart, network interruption and long-duration
reliability before considering permanent deployment.
