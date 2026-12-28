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

## Live hostname acceptance result

Owner-reported physical gateway test, December 27, 2026, at reviewed
`731bbc4b94821ba5305328e70f9625307fd70a23`:

- The 31 launcher tests passed on Backup.
- Baseline, after-clear, and after-expiry native API routing and HTTP success
  passed (3, 5, and 4 matched 2xx packets respectively).
- Local message delivery observed at 5.1s and 9.2s.
- 21 successful runtime hostname lookups, 5 while diversion was reported active;
  initial two-address scope remained stable.
- Temporary route table removed; post-cleanup native exchange and HTTP success
  passed (6 matched 2xx packets).
- Visual rendering was not verified during this remote run. A real-world DNS
  address change was not observed.

## Next bounded acceptance: bridge crash

The opt-in `--bridge-crash-test` mode uses the same dynamic hostname
configuration, owner enrollment, short leases, and independent rollback.
Only after a healthy native baseline, authenticated synthetic message delivery,
and verified active redirected INPUT does it SIGKILL the immutable Docker ID
of its own temporary no-restart bridge. The original bridge is not restarted,
modified or killed. It never kills the controller during this experiment.

After an approximately seven-second grace period following the completed kill
and process-state check, it requires an inactive diversion and observes native
traffic for 55 seconds, while the same controller PID is active and the bridge
is still stopped with exit code 137 and no restart. The test requires positive
native forwarding in both directions, correlated HTTP success and zero
redirected INPUT packets; observed flight destinations must remain within the
preflight scope. The recovery must be observed before the original 180-second
message TTL could have expired. It then performs the usual verified cleanup
and post-cleanup observation. No clear action, firmware modification, forced
device disconnection, vendor HTTP forwarding, or DNS rewriting is used.

This checks fail-open recovery from bridge loss with the controller alive.
It is not a controller-crash test and does not establish an exact recovery
latency or physical rendering. A DNS change, an upstream outage, or insufficient
device polling can yield inconclusive results.
