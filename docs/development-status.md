# Development baseline and acceptance evidence

This is the evidence register for v0.2.0. Earlier laboratory PRs #4, #5, #7–#14 and #16–#20 were consolidated into one reviewed line, tracked by [#15](https://github.com/superdingo101/ha-flightwall-display/issues/15). An early-version release does not close the [v1.0 roadmap](roadmap.md) or establish broad compatibility. No vendor service is proxied or
impersonated outside the owner-authorized dedicated display path; ordinary
flight requests go directly to the original service when idle. The
integration does not administer the gateway.

## Current implementation

- Fixed, manually selected stock No Logo profile on the tested FlightWall
  Mini 4.2.6/app 5.2.0. HA actions accept ASCII letters, digits and spaces,
  normalize lowercase to uppercase, and enforce up to 20 characters on
  each of two message rows and an optional heading of up to 14 characters (default HOME ASSISTANT). The optional second row uses a single space
  on the wire when blank. No firmware changes, layout switching, custom
  graphics/colors, or live flight/HA mixing.
- Authenticated, normally verified local HTTPS control; monotonic message
  expiry with bounded first-poll delivery and immediate cancellation on clear/replacement, revisions and boot epochs; the HA desired-state/contact sensors
  are not physical rendering acknowledgments. An idle device normally
  does not contact the local bridge when using on-demand routing.
- Separate unprivileged bridge and narrowly scoped gateway controller.
  The controller's short kernel lease expires without renewal; clearing
  or expiry returns **new** connections to native routing. Existing
  conntrack state and the display's own retry/cache behavior can delay
  the observed transition. No TLS interception, DNS rewriting, broad
  redirects, stored flight captures or upstream forwarding.
- Pull-only, tagged multi-architecture Compose companion with named volumes and a network-disabled certificate service. The owner tested the rc.2 fresh and migrated Compose paths physically; RC1 also exercised HA registration and trust alignment. Automatic CA rotation coordinates pinned HA identity and routing-controller acknowledgments. See [installation](compose-install.md).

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

## rc.2 physical acceptance

On the owner's arm64 gateway and FlightWall Mini, rc.2 was pulled and started using Compose. A migrated enrollment and a fresh independent enrollment both showed messages and returned to flights. The owner observed replacement, clear, expiry, graceful Compose restart, bridge stop/restart, controller SIGKILL followed by native flight recovery in approximately seven seconds, and forced leaf renewal with the CA fingerprint unchanged. A subsequent HA action worked. The original deployment and enrollment were restored after the fresh-install trial.

The physical renewal trial did not independently verify the message revision or original deadline. Abrupt bridge failure and control/DNS outage were tested in earlier bounded lab configurations, not repeated in the rc.2 Compose deployment. Successful API delivery does not establish physical rendering.

During an overnight run the controller intermittently reported hostname scope unavailable, returning to available after about five seconds. Five and then twelve host lookups passed in short samples; root cause is unresolved. The controller is designed to fail open to normal routing on lookup or control failure.

## v0.1.0 owner observations

The owner reported upgrading from rc.2 to v0.1.0 and subsequently observing a Home Assistant message and normal flights. Installation output and image digests were not captured. The owner also visually verified an HA toggle helper driving ON, OFF, and ON messages, followed by expiry and return to flights. This is evidence from one setup, not verification of all templates or a rollback test.

## v0.2.0-rc.1 acceptance

Published candidate source `2c62a955fcb1536ac186e5b2959105f83b39ca15` was exercised on the owner's ARM64 gateway and existing physical Mini. All three candidate images were pulled and verified for architecture, digest and source. The owner confirmed an in-place v0.1.0 Compose upgrade and matching HA integration upgrade with the existing enrollment in disposable HA; production HA was unchanged. Custom heading, lowercase conversion and expiry back to flights passed. With routing stopped for 40 seconds, a 10-second message appeared after routing restarted; when cleared before routing restarted in a separate 50-second test, it did not appear. The TLS health diagnostic was Healthy with `ha_bridge_ca_trust_aligned: true` and `ha_rotation_identity: registered`. The live five-year CA was not forced to rotate. Observations were visual/owner reported, not exact screen timing measurements.

- [#40](https://github.com/superdingo101/ha-flightwall-display/pull/40): isolated full Compose/HA CA handoff and retirement with actual routing controller and synthetic TLS traffic on amd64 and arm64. Candidate preparation was explicit; automated progression performed the transition. Active message revision/deadline retained. No physical device or live CA was involved.
- [#41](https://github.com/superdingo101/ha-flightwall-display/pull/41): isolated published-image companion upgrade and pre-rotation rollback on amd64 and arm64 retaining enrollment, HA entry, CA and routing ownership. Candidate HA integration remained loaded throughout; actual prior-version HA code downgrade and post-rotation downgrade are not established.
- All three main workflows passed after these acceptance PRs; the changes from the published RC1 source to that reviewed main head were tests only. See [#15](https://github.com/superdingo101/ha-flightwall-display/issues/15), [#24](https://github.com/superdingo101/ha-flightwall-display/issues/24), and [#28](https://github.com/superdingo101/ha-flightwall-display/issues/28) for the evidence trail.

## v0.2.0 release-source checkpoint

[PR #42](https://github.com/superdingo101/ha-flightwall-display/pull/42) promoted the accepted release metadata. Its reviewed head `d6be475d46831de446f13283cdaf8d25681ab733` was squash-merged as `6b3cfe1f0bbb0ad34f4c9c8290fdb93e2d8b6728`; main [repository validation](https://github.com/superdingo101/ha-flightwall-display/actions/runs/53100181263), [companion images](https://github.com/superdingo101/ha-flightwall-display/actions/runs/53100181296) and [lab acceptance](https://github.com/superdingo101/ha-flightwall-display/actions/runs/53100181309) passed at that commit. Compared with the physically tested RC1 source, the only runtime source change at this checkpoint was the integration manifest version; additional changes were tests and documentation. This is not proof of a stable tagged-image publication. Verify final source and published packages separately using the [release checklist](releasing.md).

## v0.2.0 shipped-version owner acceptance

The stable [v0.2.0 release](https://github.com/superdingo101/ha-flightwall-display/releases/tag/v0.2.0)
points to `1b4823ac058f667208745013df268cf79a0b59dc`. The published [tag validation](https://github.com/superdingo101/ha-flightwall-display/actions/runs/53162203792)
and [companion image build](https://github.com/superdingo101/ha-flightwall-display/actions/runs/53162203808)
passed. Both architecture manifests and image layers were independently
checked against their published digests.

After the in-place stable upgrade, the owner confirmed these five smoke
checks on the existing deployment: TLS health, registered HA rotation
identity, aligned CA trust, a short displayed message, and return to ordinary
flights after expiry. See [#2](https://github.com/superdingo101/ha-flightwall-display/issues/2)
and [#15](https://github.com/superdingo101/ha-flightwall-display/issues/15).
These are owner confirmations, not captured command output or a forced live
CA rotation. The previous acceptance evidence remains valid; no additional
physical tests were requested.

## Remaining work

- Prioritize ordinary home-Wi-Fi support in [#39](https://github.com/superdingo101/ha-flightwall-display/issues/39); current gateway requirements are unchanged.
- Investigate intermittent hostname warnings without assuming a cable or resolver cause.
- Collect operational experience with naturally scheduled CA rotation; do not force rotation on a working owner deployment for routine acceptance.
- Do not downgrade once rotation starts or if trust state is uncertain; HA integration downgrade and physical rollback remain unverified.
- Collect longer-term and independent installation evidence; test actual device/gateway reboot only with an owner recovery plan.
- User backup tooling is outside this project. Document volume contents, security and preservation without claiming a tested restore procedure.

These results are owner-reported observations of one setup, not proof of general compatibility.
