# Development baseline and acceptance evidence

This checkpoint consolidates laboratory PRs #4, #5, #7–#14, #16–#20 into
one reviewed development line, tracked by [#15](https://github.com/superdingo101/ha-flightwall-display/issues/15).
It does not close the [milestone roadmap](roadmap.md), publish a release or
authorize a permanent installation. No vendor service is proxied or
impersonated outside the owner-authorized dedicated display path; ordinary
flight requests go directly to the original service when idle. The
integration does not administer the gateway.

## Current implementation

- Fixed, manually selected stock No Logo profile on the tested FlightWall
  Mini 4.2.6/app 5.2.0. HA actions accept ASCII letters, digits and spaces,
  normalize lowercase to uppercase, and enforce up to 20 characters on
  each of two message rows. The optional second row uses a single space
  on the wire when blank. No firmware changes, layout switching, custom
  graphics/colors, or live flight/HA mixing.
- Authenticated, normally verified local HTTPS control; monotonic message
  expiry, revisions and boot epochs; the HA desired-state/contact sensors
  are not physical rendering acknowledgments. An idle device normally
  does not contact the local bridge when using on-demand routing.
- Separate unprivileged bridge and narrowly scoped gateway controller.
  The controller's short kernel lease expires without renewal; clearing
  or expiry returns **new** connections to native routing. Existing
  conntrack state and the display's own retry/cache behavior can delay
  the observed transition. No TLS interception, DNS rewriting, broad
  redirects, stored flight captures or upstream forwarding.
- Pull-only tagged multi-architecture Compose companion, stage-only
  fresh installation/migration, host-only private CA key, offline
  certificate operations, automatic leaf renewal and bounded trial
  with an independent rollback timer. These standard installation tools
  have automated coverage; physical Compose acceptance is pending.
  See [companion packaging](companion-packaging.md).

## Preserved laboratory evidence

The links below identify the earlier owner-reported results, not tests
performed on the consolidated commit. Both the underlying evidence and
the historical branches remain available.

| Gate | Recorded result |
| --- | --- |
| Fixed-diversion end-to-end visual lifecycle | [PR #5](https://github.com/superdingo101/ha-flightwall-display/pull/5#issuecomment-8127137922): two 20-character rows, mixed-case normalization, replacement, blank optional row, expiry and clear to clock; timed cleanup. |
| Native recovery after clear and expiry (static multi-address scope) | [PR #8 record](on-demand-routing.md#physical-network-acceptance-static-multi-address-scope), snapshot `96e52925b73290954dc21226440e670092618dfd`: native HTTP success before/after clear/expiry and cleanup. |
| Hostname refresh and runtime on-demand scope | [PR #9](https://github.com/superdingo101/ha-flightwall-display/pull/9) / [physical evidence](hostname-physical-acceptance.md): ordinary lookup and scope validation, native routing recovery. Actual live address change not observed. |
| Bridge and controller crash | [PR #10](https://github.com/superdingo101/ha-flightwall-display/pull/10), [PR #11](https://github.com/superdingo101/ha-flightwall-display/pull/11): native recovery with bridge stopped and with controller dead; kernel expiration verified before cleanup. |
| Disposable HA restart | [PR #12](https://github.com/superdingo101/ha-flightwall-display/pull/12#issuecomment-8154756007): original served revision/countdown, HA clear and native recovery. |
| Scoped control timeout and recovery | [PR #13](https://github.com/superdingo101/ha-flightwall-display/pull/13#issuecomment-8155245348): native traffic during timeout and redelivery with unchanged revision/deadline after recovery. |
| Finite reliability soak | [PR #14](https://github.com/superdingo101/ha-flightwall-display/pull/14#issuecomment-8156107262): nine cycles, twelve deliveries, 997.4 seconds same-process, verified post-cleanup native traffic. |
| Image packaging, safe staging, certificate lifecycle and bounded trial | [PR #16](https://github.com/superdingo101/ha-flightwall-display/pull/16), [#17](https://github.com/superdingo101/ha-flightwall-display/pull/17), [#18](https://github.com/superdingo101/ha-flightwall-display/pull/18), [#19](https://github.com/superdingo101/ha-flightwall-display/pull/19), [#20](https://github.com/superdingo101/ha-flightwall-display/pull/20): automated exact-head checks on the incremental implementations, not physical standard-install acceptance. |

Native HTTP success is network evidence, not proof that a response
contained aircraft or that a message visibly rendered; only the owner
visual tests establish the screen behavior. Historical M1/M2 proposal
and capability matrix from divergent PR #4 are retained in
[bridge architecture](bridge-architecture.md) and
[capability matrix](capability-matrix.md). The divergent PR #8 implementation
was copied into the accepted hostname experiment: its DNS regression
test file is byte-identical, and its lease implementation and isolated
kernel tests are retained with later service and outage extensions.
The static acceptance and hostname design documentation are also restored.

## Remaining gates

1. Consolidated, full-diff code and security review and exact-head CI,
   including actual HA 2026.7.4 and 2026.12.3, native amd64/arm64 companion
   image tests and isolated routing-kernel checks. No publication from PR CI.
2. Separately authorized explicit release-candidate tag and paired GHCR
   manifests; verify public pullability and exact digests.
3. Stage the standard installation on the dedicated gateway, perform a
   bounded physical Compose trial including disposable HA trust
   reconfiguration, message lifecycle, forced online leaf renewal during
   an active message, rollback and native flight recovery.
4. Develop and verify permanent enable/disable, restart/reboot, upgrade,
   uninstall and longer soak; production HA and public release decisions
   are separate gates.

Until these gates pass, this remains an experimental development baseline.
Do not use it as a supported permanent installation.
