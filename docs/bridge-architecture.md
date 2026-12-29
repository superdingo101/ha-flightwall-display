# Proposed bridge architecture and control contract (M2)

> **Historical design checkpoint (PR #4).** The proposal below is retained to preserve the original threat model, decisions and outstanding questions. It is not the current API or an installation guide. Later laboratory acceptance verified the two 20-character rows, mixed-case HA input normalization, dynamic message lifecycle, and scoped on-demand native flight recovery. See [development status and acceptance evidence](development-status.md), [laboratory acceptance](lab-acceptance.md), [on-demand routing](on-demand-routing.md) and [companion packaging](companion-packaging.md) for current implementation boundaries. No production approval is implied by merging this record.

Status: **draft, not accepted for deployment**. Tracks [#3](https://github.com/superdingo101/ha-flightwall-display/issues/3); minimum hardware evidence in [#1](https://github.com/superdingo101/ha-flightwall-display/issues/1) is still open. See the [roadmap](roadmap.md) and [protocol observations](protocol-observations.md). No production installation or automatic network provisioning is implied by this decision record.

## Decisions

1. Keep stock device firmware and the original account, configuration and flight service intact. Home Assistant owns automations, templates and control, not packet routing or the renderer.
2. Build a separately installed, least-privilege Python bridge outside `custom_components/`. Start with a synthetic, locally authored response encoder and a bounded current-message state. Keep the bridge independent of an installed HA runtime so it can be tested against a simulator before hardware or HA testing.
3. Support **explicit local-only display mode** first. Return to ordinary stock flight service via documented owner-controlled routing rollback, independent of HA or a healthy bridge. Do not implement an upstream proxy or promise automatic stock-mode restoration in this slice.
4. Honor the device's existing selected geometry. A compatible existing layout can be used after confirmation; otherwise use an explicitly selected, manually configured stock No Logo preset for the initial three-line workflow. Record the user's original preset and slot settings before any app changes, and restore manually if needed. Do not change firmware configuration on each message. Automatic layout switching, live flight mixing, hybrid overlays, custom graphics, and text colors remain separate capability gates.
5. Ship nothing based solely on a parser accepting a response. Acknowledged, served, and physically rendered are distinct states.

## Ownership and topology

```
HA config entry / automation
         |
         | authenticated, protected local control API
         v
   Bridge control listener
         |
   bounded per-display state
         |
   existing firmware response encoder
         v
   Bridge device listener <---- explicitly enrolled display
         ^
         |
   owner-managed device scope at local gateway
```

Control and data interfaces have separate listeners and exposure rules. The bridge does not create firewall rules, assign addresses, scan networks, install certificates on the display, extract account secrets, or manage firmware. HA never runs privileged commands. The user separately enables or removes the device-specific network path.

| Approach | Decision / risk |
| --- | --- |
| Dedicated authorized display Wi-Fi segment / local gateway | First validation topology because a temporary isolated device path has already worked. A Raspberry Pi is a possible host, not a mandatory product requirement. Requires a user-managed gateway, address reservation/scope and explicit rollback. |
| Existing router with narrowly scoped per-device routing | Candidate later, only if the administrator can constrain enrolled source, approved destination/service and traffic, exclude all HTTPS and unrelated clients, and restore original routing independently. No model-specific router support has been validated. |
| HA OS app/container with privileged networking | Not the initial installation method. HA Container and HA OS should both use a reachable independent bridge; no HA host privilege dependency. A separately distributed HA OS app may be evaluated later under equivalent protections. |
| Global DNS override, wildcard redirect, transparent general-purpose proxy, or TLS interception | Rejected. Excessive scope, privacy exposure and conflict with ordinary device service. |

For the first topology, approve a device-specific local route only to the previously observed flight-response service on the owner-authorized network. Verify destination scoping with the actual gateway; if a deployment cannot isolate that traffic and exclude unrelated clients/services, decline that topology. Do not intercept TLS, configuration, firmware updates, provisioning, or other normal connectivity. No routing setup instructions should be published until isolation, failure behavior and rollback have been physically tested. The bridge process itself must have no privileges for networking changes and no need for outbound internet access.

## Conservative first content profile

Proposed fixed display profile for the tested Mini firmware 4.2.6, app 5.2.0:

| Stock No Logo position | App field | Local content |
| --- | --- | --- |
| Row 1 | Airline | Fixed `HOME ASSISTANT` marker |
| Row 2 both slots | Empty | None |
| Row 3 | Origin | Message line 1 |
| Row 4 | Aircraft type | Optional message line 2 |
| Row 5 both slots | Empty | None |

This exact layout and two 16-character message lines have now physically rendered on the tested Mini in an independent local fixture; arbitrary existing layouts and the bridge/API path remain unverified. The encoder keeps the independently authored baseline structure and field types, uses only synthetic identity placeholders (never real aircraft records), sets both relevant airline title variants consistently as appropriate for the tested profile, and keeps non-visible required fields as bounded synthetic values. No stock asset is bundled or modified. The owner confirmed the app declares 20 characters for full-width rows. The prototype targets 1–20 uppercase Latin letters/digits/spaces per nonblank line; the 20-character origin case and 16-character aircraft-name case physically rendered. Verify the 20-character aircraft-name boundary and remaining supported glyphs before advertising the full limit in a release. Reject unsupported glyphs/lengths rather than silently truncate, and extend punctuation or longer limits only with evidence. An empty `ac_name` produced `N/A`; a single ASCII space rendered visually blank, so encode omitted line 2 using exactly one space. Test the contract on the physical bridge path before release. Do not use numeric slots for unrelated quantities or registration/route for arbitrary text.

An existing compatible configuration can remain unchanged. If an incompatible layout requires manual switching, clearly tell the user which slots/configuration must change and how to return to their prior layout; do not promise seamless independent profile switching. Both ordinary setting changes triggered an observed `Configuring...` interruption. Updates within the existing geometry have previously rendered seamlessly.

## Proposed versioned API (control plane only)

All endpoints require a scoped bearer credential over TLS with normal certificate verification on a non-loopback network; initial simulator/lab may bind control to loopback only. Never disable verification or place credentials in URLs. Deployment-specific TLS certificate/trust configuration is still to be validated, not a shipped setup. Each display receives a randomly generated local UUID; do not use its serial, MAC or IP as its public identity. Source-address enrollment is specifically a local network boundary, not cryptographic device authentication.

| Method and path | Contract |
| --- | --- |
| GET /v1/health | API version, service readiness/capability revision; no raw requests, credentials or network identifiers |
| GET /v1/displays | Authorized display IDs, owner labels, capability and status summaries only |
| GET /v1/displays/{id} | Active capabilities, message revision, availability, desired state, last-served revision and contact time/age; no claim of physical rendering |
| PUT /v1/displays/{id}/message | Replace current message: strict JSON `line1`, optional `line2`, integer `ttl_seconds`; require expected revision and unique operation ID |
| DELETE /v1/displays/{id}/message | Clear desired content; same revision and operation-ID contract |

API requests and responses are strict, versioned JSON. Reject unknown request fields, missing required fields, wrong types (including boolean-as-integer), non-finite values and unsupported lengths/glyphs. Provisional limits: control body 4 KiB, TTL 10–3600 seconds, one current message per display, a bounded operation cache with a defined retry window, and no externally reachable administrative enrollment in v1. Treat these as design limits rather than measured firmware limits. Use an idempotency key bound to the credential/display/operation/body: exact retry returns the original accepted revision without renewing the TTL; conflicting reuse fails. Require compare-and-set revision for mutations; reject stale revision rather than overwrite a newer command. Increment revision on clear or expiry. Use a boot epoch plus revision so a restarted service cannot accept a stale mutation against a reused revision. A bounded retry cache is scoped to a boot epoch, returns explicit stale/expired-operation behavior, and does not retain message text beyond the specified retention. No LRU eviction that permits an old operation silently to be re-executed within the advertised retry window; reject overload or require fresh revision. Final cache bounds/retry window and OpenAPI examples belong in implementation review.

Expected errors: unauthorized/forbidden, unknown scoped display, unsupported version/capability, validation failure, revision conflict, rate limit, service unavailable. HA can re-read state and request a fresh operation after conflicts; do not blindly retry non-idempotent changes. No secret, message text or request body in errors, logs or diagnostics. Control status should expose a revision and last served/contact, not a success flag saying the hardware rendered content.

## Device-facing data plane

Start with exactly the known local `POST /v2/flights` path on a separate device listener, restricted by the enrolled network source and administrator-owned scope. Reject unexpected path/method/source and oversized request bodies with bounded deadlines; measure legitimate request bounds before choosing production caps. Read only what is necessary to respond; never persist or log raw incoming data, credentials, or private request parameters. No caller-selected URLs or arbitrary forwarding. Serve original synthetic MessagePack frames only and use the response content type observed in testing. Bound serialized response size and request concurrency, avoid unbounded parsing/storage, and record only local revision/contact/error-class diagnostics. Use monotonic deadlines for content expiry; a response must be built from the currently valid message state. Acknowledge 'served' only to the extent a complete response was written, not device acknowledgment or proof of physical delivery. Determine contact timeout from measured polling and conservative reconnect tolerance.

## Lifecycle, idle and recovery

| Condition | Target behavior |
| --- | --- |
| Accepted message with TTL | Serve the current local revision on the next valid device poll. |
| Replacement | Atomically replace state and expiry; never revive earlier content after the newer message expires. |
| Clear or TTL expired | Discard message from current state immediately and serve a validated empty response on subsequent polls. The local empty-response fixture `{"v":1,"f":[]}` physically cleared the prior HA frame to the configured clock on the next probe after approximately ten seconds of display; repeated empty responses maintained the clock, and removing the temporary route restored flights. This is fixture-level evidence only; dynamic control API TTL/clear, disconnect/caching and restart behavior need separate tests. |
| Restart or crash | Default to idle; do not persist active message text, queued content, or stale flight data. Persistent local registry and secret references only, permission restricted. |
| Network loss/device not polling | Last-contact becomes stale; no promise that cached physical text disappears at its TTL. Report uncertainty. |
| Incompatible firmware | Disable custom capabilities; require owner review and restore stock via independent rollback. Never guess new fields. |
| User chooses stock flight operation | Remove approved local diversion independently of HA/control-service availability, then verify ordinary live tracking and prior app layout. No automatic routing action in HA or non-root bridge. |

**Critical distinction:** clearing local messages is not the same as returning to live flights. The device showed its configured clock in the empty-response test and may show a different no-flight screen with other preferences, and stale physical content may remain if the device disconnects. Do not label a clear as "flight mode." No synthetic frame or HA content is submitted to an external service. An eventual mixed/hybrid mode requires a separately verified authorized live-flight path; no replay of old aircraft records as current, and no unbounded/proxy-anywhere capability.

## Threat model and acceptance

| Risk | Mitigation and test |
| --- | --- |
| Unauthorized control and cross-display access | Scoped random credentials, TLS/trust verification, local UUIDs, explicit enrollment; test missing/wrong/revoked credentials and cross-display requests. |
| Enrolled-source impersonation or unrelated clients | Separate trusted segment and owner-managed source/destination scope. A local IP is not identity proof; do not support untrusted shared networks. Test an unrelated client against the listener and original network service. |
| Private plaintext on display network / egress | Non-sensitive content by default; user consent, local-only responses, separate control listener, restricted egress, no raw logs or captures in repository. Verify unrelated normal vendor connectivity is unaffected; HA content never enters it. |
| Oversize/slow/repeated requests | Strict types and size/rate/concurrency/deadline caps; fail closed, bounded retry cache, memory-only message state. Exercise invalid input and resource limits. |
| Delayed or duplicate actions | Expected revision and boot epoch, bounded idempotency semantics, atomic state transitions, monotonic TTL. Test update/clear/expiry races and restart. |
| Service failure / persistent network diversion | Owner-reviewed network change and independent rollback, an explicitly documented bounded test window before any permanent deployment; verify service-stop and HA-down removal, and normal stock flight recovery. |
| Vendor firmware/protocol change | Capability/version compatibility policy, no unsupported fields or acceptance assumptions, no firmware change; fail closed and restore stock. |

## Gates before M3 and first HA use

- [ ] Accept M1 conservative text profile, blank-line rule and initial app-declared 20-character length policy with 16-character aircraft-name fixture evidence and a remaining physical 20-character boundary check, with explicit limitations and remaining exact per-glyph/maximum-width bounds recorded. Review the evidence before formal closeout. Record unknowns and defer research, not false passes.
- [ ] Approve design/contract and threat model; define final limits with tests.
- [ ] Validate safe enrollment, isolation, constrained device-facing requests, and rollback on real hardware (including bridge unavailable), with no changes to ordinary configuration/TLS or other devices.
- [ ] Implement/test an unprivileged synthetic encoder and state engine before network-facing bridge features. Validate using only invented fixtures.
- [ ] Exercise actual authorized dynamic set/replace/clear/expiry from the control API, screen observation, restart, invalid input, and return to stock.
- [ ] Only then integrate HA config flow and automation actions through the protected control API.

This draft is not a claim of supported installation, automatic flight restoration, physical render acknowledgments, or concurrent real-flight and HA delivery. No production network settings have been changed.
