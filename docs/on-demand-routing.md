# On-demand stock-flight restoration (laboratory draft)

> **Historical bounded laboratory design and static-scope acceptance record (PRs #7–#8).** The optional runtime hostname mode and later fault/soak experiments have since passed bounded owner-run network acceptance; see [hostname physical acceptance](hostname-physical-acceptance.md) and [development status](development-status.md). The standard Compose trial is a separate implementation described in [companion packaging](companion-packaging.md). The procedures and open gates below describe the earlier experiment, not a supported production installation. Do not run older snapshots concurrently with the companion.
This is the first phase of normal-flight coexistence. It is a proposed
**bounded gateway experiment**, not a deployment or release instruction.
PR #5's fixed-diversion message lifecycle was physically accepted on Mini
4.2.6: set, replacement, two full 20-character lines, blank optional row,
expiry to clock, clear to clock, and timed rollback to stock operation.
Here the idle behavior changes at the gateway rather than in the bridge.

## Design

- While idle, the display uses its original flight service directly. Our
  application does not fetch, relay, store, inspect or alter vendor responses.
- A separate, explicitly authorized gateway controller polls the existing
  authenticated HTTPS display status API (one second target cadence, two-second whole-exchange deadline
  including TLS and response headers, verified CA and IP identity, no redirect following). It sees
  only control metadata, not message text or aircraft data. The current API
  token is reused; it is not a distinct read-only credential. The controller
  makes only GET requests.
- A nonempty, bounded desired-message lifetime admits a kernel-enforced lease
  of at most five seconds, renewed only from successful status reads. Idle,
  expired, invalid or unreadable status clears the set. A stalled/killed
  controller cannot renew the kernel timeout. A five-second lease applies to
  *new* connections, not already-established conntrack entries; nft transaction
  or device retry latency may add delay. Never flush unrelated conntrack state.
- The temporary table contains a single scoped IPv4 TCP port-80 NAT rule:
  ingress interface, enrolled device source, explicit small upstream address
  allowlist, and a local private listener address/port. Nothing is matched when
  the timeout set is empty. HTTPS, DNS, other devices and other destinations
  remain untouched. The bridge's IP restriction and control TLS remain in force.
- The bridge now closes each completed device HTTP connection to avoid stale
  local keep-alive connections across route changes; physical firmware behavior
  remains to be verified. The original fixed-diversion lab mode is otherwise
  unchanged, including its empty response on clear/expiry.
- The controller is a separate root-only, explicitly invoked utility with a
  runtime of at most ten minutes, not installed or started by HA or the bridge.
  The bridge still runs unprivileged; HA must not gain firewall privileges.
  A single-process lock prevents multiple cooperating controllers. Each run
  creates its own table, never flushes another table or changes saved firewall
  configuration. On orderly exit the table is deleted; SIGKILL may leave an
  inert empty/expired table for manual cleanup. An independent systemd runtime
  limit and cleanup procedure are still required for any physical experiment.

## Physical preflight gates

Confirm nftables and the kernel support per-element timeout on the authorized
Backup gateway, which is separate from the disposable HA host. Review existing
NAT rules, dedicated ingress, stable enrolled device source address, direct
normal flight path, and current observed destination addresses using only
redacted aggregate metadata. No guessing a vendor endpoint, broad destination
wildcards, interception of TLS, replay of credentials, or persistent rules.
In static mode the allowlist must be refreshed deliberately if the original
endpoint changes; new unlisted addresses are left alone. Optional hostname
resolution is described below. Do not run concurrent fixed-diversion probes.

Only install the controller and its configuration in a root-owned directory
after reviewing the exact code and CI/review results. Never execute a
user-writable script as root, grant HA network administration, or expose ports.
The configuration requires explicit interface, device IPv4, listener IPv4
(assigned to that ingress), listener/control ports, exact destination IPv4s,
control private IPv4, enrolled display UUID, existing trusted public CA and
private token file. Config and token must be root-owned mode 0600; the CA must
be trusted and root-controlled. Do not share these settings or tokens in logs.
The controller uses `/usr/sbin/nft` and `/usr/sbin/ip`. Static mode does not
resolve upstream destinations. It does not change or install the bridge itself.

## Optional hostname scope (follow-up laboratory proposal)

The physical test identified the original flight endpoint hostname as
`api.theflightwall.com`, with multiple public IPv4 addresses. The default
static mode remains available unchanged in behavior. To opt in during a
reviewed, bounded experiment, replace the root-controlled configuration's
`destinations` key with `"api_hostname": "api.theflightwall.com"`.
This is explicit authorization to use the trusted gateway system resolver's
current answers for this one hostname, not arbitrary hostname enrollment.
Resolve only after verifying that the device actually uses this hostname and
that the gateway resolver is trusted and matches the device's DNS view.

- Refresh via `/usr/bin/getent ahostsv4` every ten seconds, with a two-second
  subprocess timeout. Retry failures after five seconds. Accept only one
  to eight distinct public unicast IPv4 addresses; reject the whole result
  if empty, malformed, nonpublic, too large, or failed. Repeated socket-type
  rows are deduplicated.
- Snapshot age is limited to fifteen seconds from the start of lookup.
  This freshness limit is not an authoritative DNS TTL; the system resolver
  may cache results. The kernel lease is additionally capped by that local
  deadline, allowing for the bounded nft transaction. Replace old targets
  atomically, never accumulate them. DNS failure clears the temporary set;
  if clearing fails, the previous short kernel lease expires independently.
- The hostname only selects destinations. The original ingress, device
  IPv4 source, TCP port and local listener restrictions remain intact.
  No diversion while idle, no DNS rewriting, no TLS interception, no vendor
  HTTP calls. DNS queries by the gateway are the only added upstream operation
  in this mode. DNS trust is a new dependency. If the device caches an older
  or different destination, it may bypass a message; do not broaden the rule
  to compensate. No support for IPv6 is implied.
- Logs report counts and availability only, not raw addresses or payloads.
  CI simulates address replacement, failure and recovery without external
  network access. Live DNS changes and physical message delivery on the new
  mode are still unverified.

## Physical network acceptance (static multi-address scope)

December 27, 2026; physical Mini, existing enrolled test HA and Backup gateway.
Successful test snapshot:
`96e52925b73290954dc21226440e670092618dfd`.
The launcher resolved two A-record candidates and confirmed five ordinary
flight POSTs on five new connections inside that exact scope. Both the scope
and authenticated HTTPS enrollment passed; independent rollback was armed.

| Phase | Native flight POSTs | Native HTTP 2xx | Local delivery |
| --- | ---: | ---: | --- |
| Idle baseline (35 s) | 3 | 3 | None |
| Clear test | — | — | Served in 6.2 s |
| Idle after explicit clear (45 s) | 5 | 5 | None |
| Expiry test (45 s lifetime) | — | — | Served in 9.3 s |
| Idle after expiry (45 s) | 4 | 4 | None |
| After verified cleanup (55 s) | 6 | 6 | None |

All three idle windows passed native routing and HTTP success with zero
redirected input packets. No out-of-scope destinations were observed.
Cleanup removed the temporary routing table; original bridge/enrollment
were preserved. Post-cleanup native HTTP success passed; six new connections
and no RST packets were recorded. Neither test message was visually checked
during this remote run; earlier physical acceptance confirmed display text.
HTTP 2xx proves native API exchange, not that any real aircraft were in the
response. Only one of the two authorized addresses was used, so live endpoint
switching and automatic hostname refresh remain separate acceptance gates.

## Acceptance sequence

Use one temporary launcher on Backup after preflight and review, and the
existing test HA. This experiment must not run on production HA or start with
a persistent redirect. A real display's usual poll cadence was about ten
seconds. Allow one to two polls for visible updates; no claim of immediate
rendering or stock connection acknowledgement. Arrange sufficiently active
normal flight data to distinguish real flight restoration from a clock screen.

1. Observe ordinary genuine flight display before any message; no diversion.
2. Send message A (60 s), observe HA text and scoped diversion.
3. Replace with B, observe updated text; clear, observe ordinary real flights
   while controller and bridge remain running.
4. Send a short-lived message C and observe ordinary flight return after TTL.
5. While another message is active, deliberately stop the bridge, then test a
   controller termination. Confirm recovery on new connections without a manual
   redirect removal; an independent timeout remains armed. Confirm the case
   of an existing connection and ordinary device reconnect behavior as well.
6. Verify unrelated client/destination/HTTPS unaffected; verify cleanup and
   visually confirm stock operation. Record separately whether startup without
   a message/HA outage affects default behavior.

Desired state, accepted/served revision and device contact retain their old
semantics. In this mode, idle normally produces no local device contact;
Disconnected is not proof the display is offline. Do not present it as online
status in a future user-facing release without clarifying that distinction.

Kernel tests in CI simulate normal/local endpoints entirely inside isolated
Linux namespaces and check idle, active scope, clear, kernel expiry and
cleanup. No vendor endpoints or real credentials are used. Physical tests must
still verify actual firmware reconnect behavior and the gateway topology.

## Next phases

Only after the above gate is met: experiment with alternating messages and
stock flights using the scoped path. This may require a separate authorized
relay design if temporal alternation cannot produce useful dwell/rotation.
Any future upstream relay requires separate service authorization and review;
never transmit synthetic HA data upstream. Additional rows/labels, templates,
and simplified installation continue after coexistence. No unsupported custom
font, color, logo, firmware or layout claims are implied.
