# Bounded hostname-mode physical acceptance (lab only)

> **Historical bounded hostname-mode laboratory acceptance.** Pending tests below refer to the original checkpoint. For later Compose and v0.2.0-rc.1 evidence see [development status](development-status.md); use the [Compose guide](compose-install.md) for installation.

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

## Bridge-crash acceptance result

Owner-reported Backup test, December 27, 2026, at reviewed
`779b584e929381cfbb3beae777d21ce19eaec5a9`:

- Active message and temporary diversion verified before SIGKILL.
- Diversion inactive after crash grace period; same controller PID and killed
  bridge verified.
- 55.1-second observation while the bridge was stopped: six native flight
  POSTs, six matched HTTP 2xx packets, 48 native outbound and 39 native inbound
  forwarding packets, zero redirected INPUT packets, no out-of-scope flight
  destinations.
- Recovery verified before controller cleanup and original message expiry.
- Original bridge and HA enrollment preserved; final cleanup verified.
- 55.1-second post-cleanup observation: five flight POSTs and five matched
  HTTP 2xx packets. No visual confirmation required or claimed.

## Next bounded acceptance: controller crash

The opt-in `--controller-crash-test` mode first rehearses the gateway's real
systemd SIGKILL/exit-status behavior with an inert, 20-second bounded sleep
service. It then uses the same dynamic hostname and enrolled device scope,
with an independently armed rollback timer. Only for this one disposable
controller unit, no service stop/stop-post hook is installed and restarts are
explicitly disabled. All other modes retain the existing stop hook. The
launcher finally block and independent timer still clean the exact test scope;
the controller's own kernel lease remains capped at five seconds.

Backup's first controller-crash attempt stopped safely before routing was
armed: Debian 12 systemd 252.39 omitted both empty stop-hook properties from
`systemctl show --all`. The owner ran an inert sleep diagnostic and confirmed
both properties returned the explicitly empty typed D-Bus array
`a(sasbttttuii) 0`; all other required process metadata and SIGKILL status
matched before and after death. The launcher now checks omitted stop hooks
through `busctl get-property` on the exact disposable unit and rejects a
failed, nonempty or malformed response. Missing non-hook metadata still
fails preflight. This is a compatibility correction, not yet a physical
controller-crash acceptance pass.

After a healthy native baseline, verified synthetic message delivery, an active
lease and active rollback timer, SIGKILL targets only the exact randomized
temporary controller service and its children. The bridge stays running. The
test requires systemd to report the same original main process as killed by
SIGKILL, no restart, and the active kernel lease still present after process
death. If the residual lease cannot be observed, results are inconclusive;
no cleanup is used as a substitute for observing expiry.

After a seven-second grace period, the test requires the same diagnostic table
to remain present, the active-target set to be empty, the rollback timer still
armed and the same bridge and message revision still active. During the next
55 seconds it checks native forwarding both ways, correlated HTTP success,
zero redirected INPUT packets and no out-of-scope flight POSTs. It requires
controller death and continued original message state again before cleanup.
Normal cleanup and a final read-only observation follow. The experiment does
not deliberately disconnect the gateway, touch production HA, restart the
original bridge, modify DNS, or flush existing conntrack mappings.

This proves fail-open for new connections if the running controller dies,
rather than attributing restoration to a cleanup hook or message expiry.
It does not measure exact recovery latency or guarantee an already established
NAT connection is migrated, and it does not establish visual rendering.

## Controller-crash acceptance result

Owner-reported Backup acceptance at reviewed
`d019c69a3a6ccb67cc8ae3667ca2243cd67a3e1e`:

- Systemd 252 inert SIGKILL/no-hook rehearsal passed. Baseline four native
  flight POSTs and four matched HTTP 2xx packets; no redirected INPUT.
- Local synthetic message served in 8.2s; active lease verified before and
  after the temporary controller SIGKILL. Lease expired without service
  cleanup, with the bridge still running and original message active.
- During 55.2 seconds with the controller dead: six native flight POSTs,
  six matched HTTP 2xx packets, 48 native outbound and 39 native inbound
  forwarding packets, zero redirected INPUT, zero out-of-scope destinations.
- Same original active message and live bridge verified before the original
  message expiry and independent cleanup. Six hostname lookups; initial scope
  stable, one lookup during active diversion.
- Cleanup passed and original bridge/HA enrollment preserved. Five native
  flight POSTs and five matched HTTP 2xx packets during the 55.1-second
  read-only post-cleanup observation.

This closes the bounded controller-crash acceptance gate for this enrolled
device and gateway. It does not establish a precise recovery latency,
simultaneous failure behavior, or physical display contents.

## Next bounded acceptance: disposable Home Assistant restart

This is a two-host test, because Backup is the enrolled gateway and the
disposable HA container (`daylight-ha-test`, port 8124) is on `homeassistant`.
No production HA restart, credential transfer or modification to either
HA config entry is needed. The reload regression test also covers message
expiry while the integration is unloaded against an independent real local
bridge; that regression is not a process restart.

Prepare `tools/ha-restart-acceptance.py` on the HA host with a temporary,
owner-created test HA admin API token typed into a hidden terminal prompt.
The helper checks the exact disposable container name, immutable ID, bind
mount and local API listener, and matches the physical FlightWall enrollment
and diagnostic entity via the disposable registries. The HA token is used
only on loopback and is not printed, persisted or sent to Backup. The helper
waits for explicit owner authorization at the Backup ready prompt; revoke the
temporary token after the test. If the local endpoint or enrollment cannot be
verified, stop rather than selecting another HA instance.

On Backup, `--ha-restart-test` uses the existing finite hostname-mode lab
controller, bridge and independent rollback. It verifies the native baseline,
then waits up to 65 seconds for the HA helper to show a 180-second synthetic
message. Backup observes the actual physical message delivery, same bridge
epoch/revision, original decreasing deadline, same controller PID and same
running bridge. Backup never sends show or clear actions in this mode.

The HA helper shows the message via the real HA action, waits for the
served revision on HA's diagnostic entity, and restarts only the verified
disposable Docker container once. It checks a different Docker process start
timestamp with the same ID, reads the same active revision/remaining time
via the reconnected HA API, and clears that message via the real HA action.
It never retries a mutation or restart of unknown outcome. Backup requires
explicit idle transition before the original deadline, the native route and
HTTP success after clear, and verified cleanup and post-cleanup observation.
Both hosts' results are required; the network observer alone cannot prove HA
actually restarted. All physical routing changes remain bounded by the
same controller runtime, bridge lifetime and independent rollback as before.
Visual rendering is not a requirement of this test.

## Home Assistant restart acceptance result

Owner-reported acceptance on both hosts, reviewed
`b826a21b04221e0b8379b3cd85c2c6d4c3b48bc4`:

- Disposable HA 2026.11.1, verified enrollment and authenticated loopback
  API. Real show action and served revision passed. Same disposable container
  ID, changed process start timestamp, original served revision and decreasing
  countdown after HA restarted. Clear action and idle diagnostic passed.
- Backup baseline: three native POSTs and three matched HTTP 2xx packets.
  HA message served in 4.1s, positive redirected INPUT and active lease.
  Original bridge revision and deadline preserved until HA's clear.
- After clear: three native POSTs and three matched HTTP 2xx packets,
  zero redirected INPUT and unchanged local delivery. Twenty hostname
  lookups, ten while diversion was active, stable initial scope.
- Cleanup and original bridge/enrollment preservation passed. In the 55.1s
  read-only post-cleanup observation: six flight POSTs, eight matched HTTP 2xx
  markers, zero other destinations. Packet markers are not distinct responses.

This closes the bounded HA restart recovery gate for this installation, with
no additional visual claim.

## Next bounded acceptance: local control connection timeout and recovery

The owner can run `--control-outage-test` on Backup only. It does not need an
HA token or visual observation. The test simulates a temporary network timeout
between the local routing controller and the temporary bridge's authenticated
control listener; it does not simulate a whole-LAN, Wi-Fi, vendor Internet,
VPN, DNS or HA-host link outage. No interface, route, DNS configuration or
existing firewall rule changes are needed.

The exact scoped fault is a new output chain in the randomized, disposable
lab table. It has an accept policy and a single drop rule matching locally
routed output on lo to the verified local control IPv4 address and only the
temporary control port. The port is present in a kernel set for at most
75 seconds, with automatic expiration independently of userspace. The rule
does not match native flight traffic, the device listener, remote-origin
control requests, unrelated ports/addresses, or SSH/VPN packets. The
launcher checks the local route and nft batch before arming, verifies the
independent rollback, then applies the batch once only after healthy native
baseline and synthetic physical message delivery. The fault does not extend
the 5-second diversion lease. Cleanup removes the entire exact lab table.

The test requires real authenticated connection timeouts corroborated by the
fault's drop counter, same live bridge and controller, disabled diversion and
positive native bidirectional flight traffic and correlated 2xx during the
timeout. It checks the fault remains present throughout the native
observation window and then requires automatic expiration without deleting
or renewing the element. After restoration, the same original message,
revision, epoch and original monotonic deadline must remain active. A new
device-contact timestamp plus new redirected INPUT and active lease are
required, rather than merely reusing stale delivery evidence. Only then does
the launcher explicitly clear, verify normal flight routing and HTTP
success, and perform usual cleanup and a read-only post-cleanup observation.
No vendor contents are read or stored. The isolated kernel regression uses
invented local stand-ins and verifies control-port timeout, other port and
address access, peer access, native traffic, automatic fault expiration and
cleanup. The physical test remains pending until owner-run evidence.

## Local control connection outage acceptance result

Owner-reported Backup acceptance, December 28, 2026, at reviewed
`f3a1f53860f9dc1b7747c12f4a608a0cbf01d7a3`:

- All 51 launcher tests passed. Baseline: three flight POSTs, four matched
  HTTP 2xx markers and zero redirected INPUT packets.
- Synthetic message served in 5.1s, with active temporary lease and six
  redirected INPUT packets. The scoped timeout and drop counter passed.
- While the local control connection was unavailable: 35.1 seconds, three
  native flight POSTs, four matched HTTP 2xx markers, 25 native outbound
  and 21 native inbound packets, zero redirected INPUT and no flight
  destinations outside scope.
- The kernel control fault expired automatically with the same controller
  and bridge. Redelivery of the original revision and unchanged deadline
  passed. Clear and native recovery then passed: four native flight POSTs,
  five matched HTTP 2xx markers and zero redirected INPUT.
- Eighteen successful hostname lookups, one while diversion was active;
  initial address scope stable. Cleanup and original enrollment preservation
  passed. The 55.1-second post-cleanup observation contained five flight
  POSTs and nine matched HTTP 2xx markers, no other destinations.

These are packet marker counts, not unique HTTP responses. This closes
only the bounded local control-connection outage gate; no visual result,
whole-network outage, or vendor DNS failover is claimed.

## Next bounded acceptance: extended repeated-cycle reliability soak

Run the opt-in `--soak-test` on Backup alone; no HA action, token, or physical
display observation is required. The launcher uses the same temporary
controller, bridge, enrollment, verified vendor destination scope,
5-second kernel lease and independent rollback mechanism. No new fault
or traffic-forwarding mechanism is introduced.

The finite sequence repeats three clear, replacement-then-clear, and
automatic-expiry cycles (nine cycles, twelve synthetic message deliveries).
The launcher requires a healthy native baseline and a 55-second native
observation after each cycle, following the existing seven-second grace
period. Each idle window must have positive native forwarding both ways,
no redirected INPUT, unchanged local delivery, at least two distinct
matched HTTP 2xx connection tuples and no matched 4xx/5xx markers.
A DNS change, missing evidence, or out-of-scope flight poll stops the
experiment instead of widening its scope or claiming a pass.

Every mutation requires the expected prior revision and fresh scope checks.
Each message and replacement must be served under an active lease with new
redirected INPUT, maintain the same revision and original decreasing
deadline during the hold, and clear or expire as expected. The complete
sequence requires exactly 21 revision increments and the same bridge epoch,
bridge container ID with no restart, and controller PID at checkpoints.
The test requires at least 900 seconds of same-process observation,
adding native idle windows if necessary. Runtime hostname lookup evidence
must remain stable, including at least one lookup during active diversion.
A final read-only post-cleanup window requires at least two distinct
matched 2xx connection tuples, no matched 4xx/5xx or outside-scope flight
POSTs, stable scope and no temporary routing tables.

Only the explicit root-owned diagnostic soak configuration enables the
longer controller lifetime (1500 seconds); the systemd cap is 1510 seconds,
temporary bridge cap 1560 seconds, and independent rollback delay 1590
seconds. The observer stops within its 1400-second budget and does not
start another cycle with fewer than 200 seconds remaining. Other modes
retain their prior bounds. The lease duration is unchanged. Test cleanup
must verify removal of the exact temporary scope. This is a finite repeated
transition and sampled traffic reliability test, not continuous traffic or
visual verification, a multi-day soak, a physical reboot test, or a proof
of production readiness. The owner should not run other HA display actions
during the experiment.

## Extended repeated-cycle reliability soak result

Owner-reported Backup acceptance, December 28, 2026, at exact reviewed
`dbb548f01221bc653d2741f41a0f2bf094be95f7` ([original evidence in PR #14](https://github.com/superdingo101/ha-flightwall-display/pull/14#issuecomment-8156107262)):

- All 58 launcher tests and nine cycles passed (three clear, three
  replacement-then-clear, three expiry), with twelve device-side deliveries
  in 3.1–10.3 seconds and 997.4 seconds of same-process observation.
- Baseline and all nine recovery windows had 5–6 distinct matched HTTP
  2xx connection tuples, positive native forwarding in both directions,
  unchanged local delivery, no redirected INPUT packets, no observed
  out-of-scope flight POSTs and no matched 4xx/5xx markers.
- All three replacement and original-expiry checks passed; 100 successful
  hostname lookups (37 while diversion was active), with stable initial
  two-address scope.
- Verified cleanup preserved the original bridge and HA enrollment. The
  following 55.1-second window recorded five POSTs and five distinct
  matched 2xx tuples and no other flight destinations. Final soak
  acceptance including verified cleanup: PASS.

This is finite, sampled network evidence, not a new visual check, a
multi-day soak, a reboot test, or proof of production readiness. The
standard Compose lifecycle was a separate gate at this checkpoint; see the later rc.2 and v0.2.0-rc.1 physical acceptance in [development status](development-status.md).
