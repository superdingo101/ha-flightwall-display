# FlightWall Display — implementation and release roadmap

> **Current status:** v0.2.0 builds on successful v0.2.0-rc.1 owner acceptance. Custom headings, bounded first-poll delivery, pending cancellation and background CA registration are verified on one FlightWall Mini; full rotation and pre-rotation companion rollback passed in isolated CI. The dedicated gateway requirement remains. Ordinary home-Wi-Fi support is a leading v0.3.0 priority ([#39](https://github.com/superdingo101/ha-flightwall-display/issues/39)). See [development status](development-status.md) for evidence and limitations; the [issue #2 roadmap](https://github.com/superdingo101/ha-flightwall-display/issues/2) tracks broader milestones and [#1](https://github.com/superdingo101/ha-flightwall-display/issues/1) tracks hardware research.

The milestones below describe the broader v1.0 target, not requirements already satisfied by the early release. For current status:

| Milestone | v0.2.0 scope / remaining gate |
| --- | --- |
| M0 | Foundation complete. |
| M1–M2 | Minimum text capability and dedicated-gateway architecture accepted; broader device/profile and ordinary-LAN research open. |
| M3–M4 | Scoped local bridge and HA actions/configuration implemented; owner acceptance recorded. |
| M5 | Two-line messages, template example, optional headings and bounded delivery accepted; advanced presentation and independent profiles capability-gated. |
| M6 | CI matrix, scoped failure recovery and automatic trust handoff established; longer operation, independent installs and broader security/compatibility evidence remain. |
| M7–M8 | Early releases only; independent tester, broader installation and Marketplace catalog gates remain. |

## 1. Product vision and boundaries

Build an independent, local-first Home Assistant custom integration for repurposing stock TheFlightWall hardware as an information display. A user should eventually be able to install the integration from Home Assistant Marketplace, connect a securely configured local bridge, choose a display, and send authorized messages or selected Home Assistant data from an automation, script, or UI.

### Product target: independent flight and Home Assistant layouts

Preserve the FlightWall as a flight display first; Home Assistant content is an optional, independently configurable use of the same device. Users should not have to permanently replace their preferred flight layout to show a notification.

- **Flight profile:** preserve the user's existing stock layout, tracking/filter preferences, slots, brightness, rotation and idle settings. Read or change settings only through a verified authorized device capability. Restore the original profile exactly when returning to flight mode; do not claim automatic restoration until demonstrated.
- **Home Assistant profiles:** let users configure named layouts independently of the flight profile, choose the available stock layout geometries (including No Logo and logo-bearing presets), and assign each available slot to static text, selected entity state, or a HA template. Support empty slots and split rows where validated, and expose the actual field width, allowed characters and formatting. Numeric flight fields are constrained by observed firmware formatting on Mini 4.2.6: barometric altitude (m → abbreviated ft at tested magnitudes), speed (m/s → whole mph), track (rounded degrees), and vertical rate (m/s → signed whole fpm). Offer compatible, correctly labeled numeric quantities only; do not map unrelated HA values to misleading fixed aircraft unit suffixes. Alternate units, fallback and boundary behavior remain capability-gated; offer only proven capabilities, not a promise that every slot accepts arbitrary text.
- **Logo-bearing profiles:** investigate a user-authored or user-supplied custom logo in the airline graphic position for HA content, without replacing the original flight logos or publishing vendor artwork. Establish how the stock display obtains, selects, caches and renders its graphics through permitted interfaces before implementing. Validate supported dimensions, image format, colors, bounds, caching and safe cleanup/restoration. If arbitrary logos cannot be supported safely, offer no-logo mode and accurately describe any verified built-in icon options.
- **Home Assistant icon library (MDI):** in addition to custom uploaded logos, support selecting familiar `mdi:` icons (e.g. `mdi:lightbulb`, `mdi:alarm-light`, `mdi:garage`, `mdi:washing-machine`) in HA profiles and notifications, initially in the verified graphic/logo position. Allow a fixed icon, the selected HA entity's icon where available, or an explicitly configured state-to-icon mapping/template (e.g. light on/off). Resolve only validated icon IDs from a properly licensed, local asset source; retain required notices and pin/version assets. Use safe, bounded local rasterization and an accurate LED-pixel preview with readable sizing, contrast, aspect ratio, and supported color limits. Do not accept executable SVG content, arbitrary external URLs, or claim support for every icon at low resolution. Inline/per-slot icons or multiple icons require separate rendering evidence. If a format or icon is unavailable, use a documented fallback (text/no graphic); preserve real airline graphics in normal flight mode. Capabilities are subject to real hardware validation, not assumed from HA's icon picker.
- **Configurable HA text and entity colors:** offer a profile-level default text color, independent full-row or split-slot colors, and optional state/threshold/template-driven colors (e.g. garage open = red, closed = green; battery level = green/amber/red). Support separate icon/graphic color selection where verified. Present a color picker limited to the device/preset's measured palette or RGB precision; provide an accurate preview and a native/default-color reset. Preserve readable contrast, supply a textual state/alert indicator rather than relying on color alone, and define a safe default for unavailable entities, invalid templates or unsupported colors. In hybrid mode apply color only to selected HA slots if independent rendering is confirmed; never unintentionally recolor real flight fields or airline logos. Verify whether the firmware supports text color at all, its granularity and update behavior, independently of the observed multicolor stock airline graphics; do not infer configurable text color or arbitrary RGB support from those logos. If only a shared/global text color or stock palette is supported, expose only that capability with explicit scope and safe restoration; otherwise retain default text color.
- **Mode controls:** target Flight, Home Assistant and temporary HA overlay modes (restore flight mode on expiry/clear). Also investigate a blank/off mode through authorized controls. Expose mode and active profile through HA UI and actions when proven, including automation-driven switching and return to normal operation. Never silently route HA content upstream, alter global settings or require the original app to remain connected. If the device cannot read/write layouts or restore them automatically, offer an explicit supported manual layout workflow instead. Default rapid mixed/overlay content to the currently configured stock geometry and never repeatedly reconfigure the device to alternate frames. On the tested Mini (firmware 4.2.6, app 5.2.0), both ordinary display-speed changes triggered a visible `Configuring...` screen about ten seconds after the app accepted the value; port-443 bursts were temporally correlated with those changes, but the configuration path is not established. Treat independent applied layouts and seamless switching as separate capability gates; any future supported layout transition that interrupts rendering must be described honestly.
- **Interspersed flight and HA messages:** support an opt-in mixed rotation that continues showing real flight frames, inserts independently authored HA message frames at a user-configurable interval (e.g. after N flights or every N seconds, only if cadence can be verified), and resumes flights. Provide opt-in priority, per-message dwell time, expiry, and a configurable policy when no real flights are available. Preserve the user's flight filters and layout, distinguish HA messages visibly from actual aircraft information, and avoid starving live flights. Where firmware scheduling is limited, offer only measured supported cadence controls rather than a timing guarantee.
- **Hybrid flight + HA layouts:** allow one or more chosen full rows or individual split slots (e.g. the bottom row) to be reserved for a live HA entity, template, or notification while the remaining slots and airline logo continue to show real flight information. Permit persistent or temporary overrides and an explicit clear operation that restores the original flight fields. Show exactly which original information will be replaced; if a field is shared by more than one slot or used for aircraft identity, logo selection, filtering or scheduling, do not silently change other slots or semantics. Only support a mapping when its independence is verified; otherwise reject that mapping or offer a compatible layout. Preserve all unselected flight data and distinguish the local HA content from actual flight facts.
- **UX:** capabilities are per model/firmware and per preset. A layout editor should show available slot geometry/width and a preview, warn of clipping and firmware-fixed formatting, and prevent unsupported mappings. A user can keep flight preferences in the original app and independently author HA profiles, with a clear distinction between saving a profile and applying it.

Current evidence: the tested Mini physically rendered six independently mapped text sources (airline, callsign, registration, origin, aircraft name and destination), plus a firmware-composed route from the two IATA codes, across all seven No Logo slots (full rows 1/3/4; split rows 2/5). Both split rows were populated, variable-length MessagePack decoded and rendered, and clipping/ellipsis and a Registration fallback for `OUT:64F` versus `REG123` were observed. A new `LOCAL PROBE` headline appeared with `ch` omitted, followed by physical rendering of two fully independently authored one-record responses (`SYNTH CONTROL` and `HA INDEPENDENT`), with no captured flight data or opaque metadata in either body. See the [reproducible synthetic fixture and physical observations](protocol-observations.md). The configured Mini also maintained synthetic content throughout a three-minute run and rendered a fresh synthetic headline after a power cycle (first local response at ~124 s; ordinary vendor connectivity outside the local flight-response path remained available), then resumed real flights after rollback. This establishes independent payload feasibility, short-duration persistence, and configured-device cold restart, not fully offline boot, minimal field requirements, metadata semantics, indefinite persistence or production routing. A controlled synthetic multi-record experiment demonstrated a consistent A → HA → B rotation with the stock three-second dwell, and a separate authorized recorded-commercial-flight experiment demonstrated a destination-row-only override in the Default logo-bearing preset while preserving the rendered airline logo, route, aircraft type and origin. These establish rotation and selective-field feasibility under test conditions; live-feed mixing, additional HA entity mappings beyond the owner-verified toggle example, user-configurable scheduling, field limits beyond the accepted three-row text profile, independent profile switching, arbitrary slot independence, custom logos and configurable text colors remain unverified. A labeled independent synthetic-frame test confirmed that the observed three airline identifier fields can select an existing multicolor stock airline graphic with a non-airline synthetic callsign; empty identifiers with a carrier-prefixed synthetic callsign retained the generic icon. A subsequent single-field physical test confirmed that `al_code` alone was sufficient to select the tested existing stock graphic, whereas `al_op` alone and `al_paint` alone (same tested value) rendered the generic aircraft silhouette. A subsequent synthetic rotation selected distinct matching stock logos for two known codes and the generic aircraft silhouette for an experimental code, with no observed separate HTTP asset requests or outbound port 443 traffic during the capture. This supports local availability of these graphics, but embedded versus cached storage, general code recognition, field precedence, custom graphics and independent text colors remain unverified. This is evidence of color-capable graphics hardware, not evidence of an independently configurable text color mechanism. See [#1](https://github.com/superdingo101/ha-flightwall-display/issues/1). Treat these as product targets rather than release claims. Automatic profile switching and custom graphics are capability-gated beyond the minimum working text MVP; unsupported advanced features must not block an otherwise useful prerelease.

### Evidence as of project initialization

| Confirmed | Not established |
| --- | --- |
| A real FlightWall Mini running stock firmware rendered the synthetic callsign `HATEST` from a locally served response. | Arbitrary text layout, pixel/framebuffer access, custom graphics, or ability to remove the aircraft icon/fixed labels. |
| Flight information was fetched using an unencrypted HTTP request with structured request and MessagePack response data during an isolated test. | That this behavior is a supported public API or will persist across firmware revisions. |
| A same-length callsign change preserving the remaining response fields was accepted. | Semantics of all fields, including the observed stable response metadata; whether a fully synthetic response can be built without a captured template. |
| The test was implemented using a temporary, device-scoped local network path without modifying firmware. | A production routing strategy, reliable automatic setup, independent display identity, stable refresh behavior, or compatibility across different networks. |
| Initial repository checks passed: metadata tests, hassfest, Marketplace validation. | A functioning integration, HA runtime compatibility, or catalog inclusion. |

Current evidence must not be generalized to a Widescreen or another Mini hardware/firmware revision. The absence of an observed restriction is not proof of an absent restriction. Evidence should be collected on owned or explicitly authorized hardware only.

### Constraints (non-negotiable)

- No opening enclosures, replacing firmware, accessing undisclosed credentials, defeating access or subscription controls, or relying on undocumented vendor entitlements. Stop and reassess if further progress would require such a step.
- No impersonation of third-party devices or service; no synthetic flight data submitted upstream. No vendor executable, proprietary assets, captured production payload, private device identifiers, precise home coordinates, credentials or raw captures in the repository.
- No broad DNS/network interception, TLS interception, certificate manipulation, or global firewall/routing changes. Respect other hosts and preserve their service availability. A device-specific, explicitly authorized local network path and rollback are prerequisites.
- Home Assistant must not run root shell commands, install network rules, reconfigure a router or hotspot, or require administrative access to the host/network. Network setup is an independent, explicit user operation, with documented restoration.
- Device-facing plaintext traffic is inherently not confidential. Default to non-sensitive display content, document visibility risk, avoid internet exposure, and never transmit Home Assistant tokens or secrets to the physical device or manufacturer.
- Do not market the project as supported by either vendor. Every advertised feature, model, firmware version, HA version and deployment path must be tested.
- Avoid overengineering, cloud dependency, and unrelated features. Build the smallest useful vertical slice first.

## 2. Release scope

### Original MVP target (early-release scope; remaining gates tracked above)

1. One tested FlightWall Mini hardware/firmware combination.
2. A safe documented local bridge installation and per-display opt-in routing procedure, with ability to restore stock network operation. No firmware changes.
3. A Home Assistant UI-based config flow to pair with the bridge and select a registered display; a device and availability/status diagnostic entities.
4. A validated short-text message action using only confirmed stock rendering fields. Clear/reset action and bounded message lifetime if proven feasible. The UI must accurately communicate limitations and delivery state.
5. Native HA automations can render entity values or short alert text through templates before invoking the action. Users can create weather, sensor or calendar notifications without the integration collecting calendar contents or polling unrelated entities.
6. Local display content is generated from synthetic records, or another independently validated safe protocol mechanism; it never requires users to supply a real aircraft response capture.
7. Graceful shutdown, service restart/reconnect, version mismatch and recovery; reproducible tests and troubleshooting documentation.

### Follow-on features (capability-gated)

A rotating set of HA messages; interspersed real-flight and HA message frames; hybrid flight layouts with explicit row/slot-level HA overrides; independently configurable HA display profiles with full-width and split slots and logo/no-logo presets where verified; weather/time/calendar templates and examples; message priority/expiry; quiet/working-hours scheduling via HA automations; mode switching and exact restoration of the user's normal flight layout; user-supplied custom logos, native-style HA MDI icon selection/state-dependent icons, and configurable HA text/entity colors (profile, row or individual slot; fixed or state/threshold/template-driven) wherever verified; multiple displays; additional supported hardware. Prefer HA's existing helpers, templates and scheduling rather than inventing an independent rule engine. Direct mode restoration is higher priority than convenience features.

### Explicit exclusions until proven

Full-frame graphics, custom pixel canvas, new fonts/layouts or unverified text/graphic color control, removal of firmware-generated labels/icons, touch interactivity, firmware OTA management, vendor account management, paid/subscription feature replacement, automatic router configuration, and a claim that the integration supports every FlightWall. If layout remains fixed, expose it honestly as a limited text display rather than calling it a general-purpose dashboard.

## 3. Original architecture proposal (M2 design target)

This section retains the design target; current deployment details and trust boundaries are in the [Compose guide](compose-install.md) and [automatic CA rotation](automatic-ca-rotation.md).

```
Home Assistant (Marketplace integration)
      |
      | Authenticated local, versioned bridge control API
      v
Separately installed local display bridge
  - device registry and capability contract
  - bounded current-message state / expiry
  - protocol adapter and validated synthetic response generator
  - availability, health and privacy-safe diagnostics
      |
      | Explicitly scoped local device-facing network path
      v
Stock FlightWall Mini
```

The bridge is the proposed default because Home Assistant installations vary and Marketplace installs integration files, not privileged networking infrastructure. Prefer a documented user-authorized configuration on a supported isolated network or device-specific gateway; compare alternatives only where they preserve the same boundaries. Do not require a Raspberry Pi as such if a general supported deployment can safely host the bridge. Do not assume an ordinary Marketplace install alone is enough. A separately distributed HA OS app, if worthwhile later, is a different delivery mechanism and must not be embedded as an app in the Marketplace integration repository.

**Ownership split:** HA owns automations, user-facing entity/action state and authorization. The bridge owns validated local display state, serving the device-facing protocol, and reports delivery evidence. The user's network administrator owns the network path. The device's original firmware owns layout/rendering. Do not conflate any of these.

**Design contracts to specify before implementation:**

- A versioned control API for health/version, supported display enumeration, capability description, current message/status, set/clear operations, and mode changes if verified. HA must handle incompatible versions and unavailable/disconnected states without crashing.
- Device identity must remain stable across IP changes and be locally generated/registered without exposing a real device identifier upstream or in public logs.
- Separate control and device-facing interfaces by port/network and access control. Pairing/credentials are created per deployment, scoped to the minimum authority, never logged; allow rotation/revocation. Use transport protection appropriate to the trusted control network; document requirements for untrusted/shared networks.
- No broad external requests, open proxy, arbitrary HTTP forwarding, dynamic code execution, unsolicited routing edits or network auto-discovery by scanning. Bound payload sizes, message length, simultaneous requests, queue size, rates, deadlines and retries. Reject unsupported fields and malformed frames. Use monotonic deadlines for local expiry and bounded persistent state where justified.
- Distinguish **queued**, **served to device** and **device-rendered**: rendering normally requires visual/other verified evidence and may not be observable programmatically. Never report a guaranteed display update from a successful HTTP/bridge acknowledgment alone.
- Decide on explicit local-only custom mode and stock restoration behavior. Do not silently proxy requests containing private smart-home content to the manufacturer. A failure policy must prioritize privacy; a stock-mode restoration process must be independent of a functioning HA instance. If live mode switching is not safely feasible, document manual rollback instead.
- Mixed-mode and hybrid delivery require an explicitly authorized and verified source/path for the real flight data, maintaining existing entitlements and original request semantics. Separate genuine flight records from local-only HA frames and local-only presentation copies; never publish, send, or feed altered records, fake flights, HA content, or HA credentials upstream. No arbitrary proxy, cloud credential extraction, access-control bypass or replay of stale flight data as live. Require deterministic interleaving, expiry and fallback semantics before enabling these capabilities; if no safe path exists, retain stock restoration and local-only custom mode.
- Settle package/distribution boundaries: bridge code and tests may initially live beside the integration outside its installable folder; HA-installable runtime dependencies belong under `custom_components/flightwall_display/` or a versioned package dependency. Defer a separate bridge repository or HA OS app until it has a genuine independent release need.

## 4. Milestones and exit gates

All milestone IDs are stable. Work items may be split into focused GitHub issues and PRs. Dependency order governs implementation, not a calendar deadline. Each item needs evidence and review before being checked off in issue #2.

### M0 — Foundation (complete)

- Public MIT-licensed repository, original project icon, integration domain `flightwall_display`, readme, security/contribution policies and `hacs.json`.
- Baseline validation workflows and metadata tests.
- Real device proof: replacement callsign visible.
- Document the result without publishing personal data, raw captures or vendor assets.

**Evidence:** [initial validation run](https://github.com/superdingo101/ha-flightwall-display/actions/runs/52023384924), [hardware characterization issue](https://github.com/superdingo101/ha-flightwall-display/issues/1).

### M1 — Characterize stock firmware and formalize capabilities

**Depends on:** M0. **Tracking:** [#1](https://github.com/superdingo101/ha-flightwall-display/issues/1).

- **M1.1 Baseline and controlled experiments.** Record model/hardware/firmware/app versions privately and publish only nonidentifying compatibility results. Repeat control and modified-message tests with reversible, time-bounded procedure. Use a single independent variable per test, record observed screen and protocol result, and restore normal operation after each batch.
- **M1.2 Field mapping.** Determine which text fields drive callsign, route, and description; ascertain supported character set, maximum rendered length, clipping/scrolling/wrapping, empty/missing/null behavior, and effects of changing field order and type. Record fixed labels, numeric formatting, icon classes, and mode-specific behavior. Map every available slot and preset, including split rows, to verified display capabilities. Investigate authorized layout read/apply/restore and stock logo rendering/custom-logo feasibility independently; establish whether an original simple raster icon can be rendered, refreshed and restored at the native dimensions before promising HA MDI icon rendering; do not assume configuration changes, arbitrary graphics or pixel access are available. Investigate supported text color controls independently from graphic colors via permitted device behavior. Characterize palette/RGB precision, profile/global versus row/split-slot scope, stable refresh, layout/preset differences, independent icon/text colors, and exact stock-color restoration. Physically test representative fixed and changing text colors, contrasting adjacent slots and hybrid preservation where supported. Distinguish protocol acceptance from visual rendering.
- **M1.3 Timing and lifecycle.** Test response cadence, repeated messages, single versus multiple record rotation, content changes, stale messages, reboot/reconnect, temporary unavailable bridge, and restoring stock behavior. Record whether rotation and expiry can be controlled reliably. Characterize a real-flight/HA mixed sequence and selective row/slot override on an authorized device, including preservation of unselected real flight fields, logos, filtering and identity where feasible. Test duplicate-field aliasing, firmware ordering/deduplication, transition flicker, no-flight behavior and clear/expiry; do not claim seamless switching or exact scheduling without evidence. Test conservative bounds; avoid stressing the device or network.
- **M1.4 Synthetic response feasibility.** Determine minimal required fields and valid value types from controlled synthetic experiments. Treat metadata/hash-like fields as unknown until demonstrated; do not try to defeat any integrity or access checks. Build original synthetic fixture values without real aircraft records, private coordinates or copied captures. Identify what data can be absent or fabricated safely for a local informational screen. If independent locally authored responses are not feasible without protected material or control bypass, stop and reconsider the design.
- **M1.5 Capability matrix.** For each feature, document confirmed/unsupported/unknown status, tested platform, input bounds, physical output, timing, failure result and recovery. Define the least capable useful MVP. Include test cases for invalid/unsupported values without relying on disruptive fuzzing.

**Exit:** one repeatable useful custom message, independently generated safe response, stable field/character limits, repeatable update path, safe recovery, and documented evidence for each claimed capability. If the minimal useful display cannot meet these gates, stop before M2 and revisit the product scope. Full custom graphics are not required.

### M2 — Select safe architecture and network enrollment

**Depends on:** M1.

- **M2.1 Decision record:** compare supported device-specific local routing/enrollment approaches, with tradeoffs for HA OS, HA Container, network isolation, router support, discovery, restarts and recovery. Prefer minimal explicit configuration, not global DNS replacement or interception.
- **M2.2 Threat model:** trust boundaries, identity spoofing, unauthorized messages, sensitive plaintext, credentials, accidental upstream forwarding, shared hosts, cross-device routing, denial of service, network config persistence, and firmware changes. Define fail-safe behavior and unsupported environments.
- **M2.3 Control contract:** versioning and capability negotiation; display registration, authenticated operations, strict schemas, bounded queue/expiry, acknowledgments, retryable errors, correlation/ordering; no claims of physical rendering from acknowledgment. Draft a transport and persistence decision.
- **M2.4 Safe provisioning:** create explicit, user-reviewed network setup and rollback instructions. Validate scope with an authorized test display and unrelated clients. Verify no change to unrelated traffic, no sensitive data egress, and restoration even if HA or bridge is unavailable. Keep bridge setup independent of HA Marketplace installer.
- **M2.5 Publish architecture/operations docs** and an integration/bridge compatibility policy, including any required network equipment and limitations.

**Exit:** accepted decision record, control interface specification, privacy/security review, real-device network proof and verified rollback. If routing depends on brittle or invasive settings, do not distribute it as a general-purpose installer.

### M3 — Implement local bridge and protocol engine

**Depends on:** M2.

- **M3.1 Protocol adapter:** independent module for validated synthetic response construction and conversion from domain-level display messages. Explicit wire version/capability rules; bounded decode/encode, character/length validation and meaningful errors. Build test fixtures containing only invented values. Handle unsupported firmware gracefully.
- **M3.2 Display state:** per-device registry and finite state machine (unconfigured, idle, custom message, degraded; stock mode only if validated). Bounded storage/queue, deterministic priority/expiry/race handling and repeated-update behavior. Default to idle after uncertain recovery; never persist private message content without a justified explicit feature.
- **M3.3 Device interface:** only serve enrolled devices on the selected local path; strict address/path/protocol validation, response/input size bounds, limited concurrency, timeouts, cancellation, and sanitized error logging. Refuse unrelated requests. Never send local message data to external services.
- **M3.4 Control API:** authenticated health/version/capabilities, registration and per-device message operations; least-privilege scoped credentials; version negotiation; request IDs, idempotency/ordering where needed, consistent status and error semantics. Default closed to unexpected clients.
- **M3.5 Operational packaging:** choose reproducible build/dependency files and versioned local service distribution; non-root runtime; minimal filesystem/network capabilities; health/readiness checks; documented configuration, logs, secret handling, upgrade/downgrade and uninstall. Network changes remain outside runtime setup and require user authorization.
- **M3.6 Test/acceptance:** unit tests for protocol and state; integration tests with synthetic clients; malformed, oversized, timed-out, concurrent, unauthorized and cross-device requests; expiry under restart/clock changes, loss of bridge and restoration. Prove custom content reaches the physical device without using captured vendor data, and verify normal operation can be restored.

**Exit:** versioned bridge release candidate works locally across a hardware test session; no root runtime or unrelated network modifications; independent security/failure tests pass. Document which parts of the transport/deployment are experimental.

### M4 — Home Assistant integration MVP

**Depends on:** M3. Integration remains `flightwall_display`.

- **M4.1 Config flow:** discover nothing by default; user provides local bridge endpoint and scoped credential/pairing, connection tested asynchronously, display selected from authorized registry. Avoid duplicate entries and stable-ID collisions. Handle invalid/unreachable endpoints, auth failure, unsupported capabilities/version and migration/reconfiguration; translate user-facing strings.
- **M4.2 Client abstraction and lifecycle:** typed async API client, clear timeout/error taxonomy, bounded backoff, no blocking I/O on HA event loop, cancellation and clean unload/reload, proper resource cleanup. Leverage HA's shared client/session and config-entry lifecycle rather than background scripts.
- **M4.3 Device and entity registry:** stable per-display identifier, manufacturer/model as verified, available/unavailable status from bridge and last contact, supported mode and message state where observable. Only expose safe diagnostics. Do not take a physical render claim from API delivery status.
- **M4.4 Native actions:** start with set/show message and clear/reset where verified. Use validated schemas, per-device targeting and fields driven by actual M1 capability limits. Define deterministic truncation or rejection and visible feedback. If mode is verified, expose an appropriate control; avoid phantom controls for unsupported capabilities. Provide descriptive translated action metadata.
- **M4.5 HA lifecycle and UX:** offline/reconnect, bridge/device reboot, config-entry unload/reload and removal, options/reconfigure, duplicate protection, version mismatches and actionable repair guidance. Add diagnostics that exclude private addresses/credentials/message text; protect secrets from exceptions and logs.
- **M4.6 Vertical slice:** install on disposable HA through custom repository path, configure an actual device, call a HA action and independently observe the physical display. Test automation-triggered and template-rendered message, clearing/expiry, availability transitions, restarting both components and rollback.

**Exit:** fully functional minimum HA integration, no network privilege, actual hardware end-to-end proof, and all HA integration lifecycle and validation tests passing. Versioned integration release remains gated on M6.

### M5 — Useful HA-driven display content

**Depends on:** M4; prioritize by confirmed M1 capabilities and user demand.

- **M5.1 Reusable examples:** short notifications, temperature/weather, doors/garage, washer/dishwasher, and upcoming calendar event summaries using existing HA automation templates. Treat all content as opt-in; do not enumerate or upload private data.
- **M5.2a Delivery opportunity:** v0.2.0-rc.1 owner acceptance verified the bounded extra two-minute opportunity for a completed first device-poll response after the requested lifetime, and cancellation of a pending message. Clear and replacement take precedence. A served response is not confirmation of physical rendering; v0.1.0 did not provide this extension.
- **M5.2 Message rendering:** explicit character/length capabilities; safe formatting of missing/unavailable entity values, units and timestamps; priority or preemption and expiry only if the bridge contract supports them. Support multi-line or rotating content only if it was verified; otherwise provide a transparent one-field fallback.
- **M5.3 Mode and cadence:** stock/custom mode preference if safe and proven, recovery from no content, configurable quiet hours via HA automations, bounded refresh and coalescing of rapid updates. Avoid excessive device wakeups or busy loops.
- **M5.4 Independent layout profiles, logos and colors:** implement capability-aware HA profile editing, per-slot static/entity/template values, preview and validation, logo/no-logo presets, and safe stock layout preservation/switching/restore if verified. Add custom user-provided logos and a validated local MDI icon catalog/picker only after permitted stock rendering capabilities and exact restoration are proven. Support explicit icon selection, optional entity icons and configured state-dependent icon mappings/templates where verified; validate identifiers, rasterization, dimensions, visibility, caching/invalidation, updates, error/unknown-icon fallback, supported colors, and license compliance. Implement fixed profile/row/slot text colors, conditional entity state/threshold/template color mapping, and independent graphic/icon colors only at verified granularity. Validate the supported color palette or bounded RGB values, update color with entity changes, preview actual LED color limitations, show text status alongside color, and test invalid/unavailable-value fallback and legibility. Confirm hybrid coloring affects only selected HA slots, and exact restoration of existing stock text colors and airline graphics on clear/expiry/restart. Test representative simple icons and physical legibility at the target resolution, and ensure stock airline logos are not replaced outside HA content. Test the user's selected stock profile before and after HA overlays, including expiry, restart, user edits, and failed mode transitions. Unsupported capabilities must be clearly disabled or documented.
- **M5.5 Multi-device/advanced controls:** only after the single-display MVP is stable. Test device isolation and independent configuration before offering multiple display support. Do not promise Widescreen compatibility without actual hardware.
- **M5.6 Mixed flight/HA presentation:** implement and physically validate two independently selectable capability-gated modes: (a) intersperse clearly identified HA frames with genuine live flight frames using supported user-configurable cadence, dwell, priority and expiry; (b) render genuine live flight frames with one or more user-selected rows/split slots replaced by local HA entity/template/message values, leaving other rows, identity and stock logo correct. Provide explicit enable/disable, independent configuration and preview, temporary or persistent row overrides, and clear/reset restoring the exact original fields without losing flight preferences. Test busy and empty flight feeds, stale/unavailable HA data, repeated/aliased fields, partial failures, restart and user settings changes. No original-flight counts or display timing guarantees beyond measured firmware capabilities. All transformations stay on the authorized local display path; unsupported combinations must be disabled or clearly documented. These are planned product features, not requirements for the first useful text prerelease if hardware or safe routing cannot yet support them.

**Exit:** documented recipes verified against a real display; unsupported features visibly unavailable; tests prove consistent state, expiry and failure behavior. Defer nonessential features to later releases rather than delay the useful MVP.

### M6 — Reliability, compatibility, security and test gates

**Depends on:** M3–M5; test planning begins in M1.

- **M6.1 Reproducible test framework:** align Home Assistant runtime tests with supported HA/pytest versions; choose and pin compatible dependencies; separate pure protocol/bridge tests from real HA runtime tests and physical-device sessions. Test the current stable HA + Marketplace and the intended minimum legacy HA/HACS release if support is feasible. Determine actual minimum version from results, not assumption. Consider a maintenance policy for supported HA releases.
- **M6.2 Unit/contract tests:** all protocol/capability conversion branches, boundary lengths, missing data, serialization, malformed input, unsupported versions; state-machine transitions, auth/rate/size bounds, TTL, concurrency and clear/reset; config flow, entry migration and lifecycle, entity registry, action validation, offline/recovery.
- **M6.3 Integration and fault tests:** bridge ↔ HA version compatibility, device simulator using synthetic fixtures, real responses on authorized hardware, restart while serving, device disconnect, invalid/missing credentials, partial failure, network loss, stale state, rapid updates, duplicate operations, HA restart and unload. Test network rollback and stock restoration. For mixed modes if implemented, use independently generated synthetic fixtures to assert deterministic interleaving, non-starvation, exact preservation of unselected genuine-flight fields, clear/expiry and safe fallback on missing/stale data, plus real-device checks of logos and layout. Assert local HA content and altered presentation copies never enter upstream traffic.
- **M6.4 Security/privacy acceptance:** verify no unexpected outgoing connection or sensitive upstream content, no HA tokens in device-facing traffic, no access from non-enrolled clients, no cross-device effects; test restricted listeners, credential rotation, redaction, logs and uninstall cleanup. Privilege review; independent code/security review with exact head SHA and resolved findings.
- **M6.5 Reliability acceptance:** proposed baseline of 24 hours of controlled real-device operation with periodic updates, followed by deliberate component/device restarts and a network restoration test. Observe resource growth, bounded state, message latency, request cadence, and errors; agree quantitative thresholds from measured baseline and document them before prerelease. Report measurement environment and known limitations.
- **M6.6 CI safeguards:** retain Marketplace validation and hassfest without blanket ignores; add lint/static validation, unit/HA/bridge suites, coverage gates for implemented production behavior, dependency/security checks, and release checks. Start with full exercised behavior and set explicit coverage targets when code exists; do not weaken coverage or skip regression tests to make a build pass. Do not publish a release until required checks and exact-head review are clean.

**Exit:** required CI and review evidence, successful compatibility/run matrix, security/privacy/failure checks, measured hardware evidence and reproducible rollback. Unverified environments must be marked unsupported.

### M7 — Early access and installation acceptance

**Depends on:** M6.

- **M7.1 Documentation:** supported hardware/firmware, HA versions and network deployment; bridge install/upgrade/rollback, credential handling, privacy limits, how to restore original operation, troubleshooting and FAQ. Explicitly show limitations of stock layout and separate network setup requirement. Include screenshots using synthetic non-sensitive content and an original project icon.
- **M7.2 Opt-in prerelease:** version integration and bridge/API compatibility; tag and publish a GitHub prerelease only once the minimum useful workflow is functional. Ensure manifest/release version consistency and tested minimum HA release in `hacs.json`; changelog and known limitations. Do not instruct general users to install the development branch.
- **M7.3 External tester acceptance:** invite authorized opt-in users with supported hardware and network configurations. Verify installation through Marketplace custom repository and legacy HACS where compatible, config flow, real message, outage/recovery, update and uninstall, and return to normal device operation. Record sanitized evidence rather than relying on a screenshot alone. Resolve regressions and revise support claims.
- **M7.4 Stable readiness review:** re-run required CI at exact head, review dependency changes and support policy, close blocking defects, confirm documented install/rollback/migration against shipped version.

**Exit:** successful end-to-end tester experience on supported configurations; zero unresolved release-blocking functionality, privacy, security or data-loss defects. If evidence remains limited, keep the release experimental.

### M8 — Stable release and Marketplace catalog

**Depends on:** M7.

- Confirm current [Marketplace integration publishing requirements](https://contributors.home-assistant.io/marketplace/guides/integrations/) and [catalog submission process](https://contributors.home-assistant.io/marketplace/guides/catalog/) at release time.
- Publish full GitHub release with synchronized version, changelog, tested minimum HA version, supported deployment and recovery instructions. Keep MIT license, issue tracker, brand icon, README and topics; Marketplace validation and hassfest pass without suppressions.
- Verify clean install, upgrade from prerelease, reconfiguration, and uninstall on supported HA Marketplace/legacy HACS paths. Validate package contains all runtime requirements and never bundles privileged network installers in the integration.
- Submit a catalog inclusion PR to `hacs/default` for the integration type, with required release and validation evidence, and respond to maintainers. Do not describe the integration as catalog-listed until accepted.
- Define post-release maintenance: support triage, firmware regression tracking, release notes/security reporting and compatibility testing. If a firmware update changes behavior, disable unsupported capabilities safely rather than guessing or attempting a control bypass.

**Exit:** stable release meets every acceptance gate; Marketplace catalog status is clearly reported. Catalog acceptance is an external dependency, not guaranteed by passing CI.

## 5. MVP acceptance matrix

The following proposed gates form the minimum release register; link PRs, CI runs and sanitized hardware evidence for each. Replace provisional thresholds only with documented measured evidence and reviewer approval.

| Gate | Acceptance evidence |
| --- | --- |
| A01 Hardware capability | Synthetic controlled text physically visible, observed field limits and unsupported features recorded. |
| A02 Independence | Independently generated local response works without raw captures, vendor secrets or paid features. |
| A03 Reversible network path | Only enrolled owned device receives local responses; unrelated clients unaffected; restoration verified. |
| A04 Local bridge security | Unauthorized control/data paths rejected, bounded request behavior, no secret or HA content leakage, least privilege. |
| A05 Pairing and identity | HA config flow handles success, invalid config, auth, version mismatch, duplicate and reconfiguration; stable entry/entity identity. |
| A06 Native action | HA automation calls action; accepted local state, served status and physical result distinguished; errors actionable. |
| A07 Lifecycle | Reload/unload, component/device restarts, disconnect/reconnect, expiry, clear/reset and cleanup tested without stale private content. |
| A08 Stock restoration | User can restore original network/device behavior even if HA is down; no persistent unrelated network changes. |
| A09 Compatibility | Minimum/current supported HA versions, bridge protocol and device model/firmware documented with actual results. |
| A10 Reliability | Controlled long-run test and measured resource/latency evidence; no unbounded queue/log/store growth; fault scenarios pass. |
| A11 Packaging | Clean install and changelog/version metadata verified; Marketplace and hassfest checks pass; release assets correct. |
| A12 Release review | Exact-head CI/review clean, user-facing docs and security review complete, prerelease acceptance evidence preserved. |

## 6. How we manage the work

- Use issue #2 for milestone status; each milestone gets focused implementation issues as dependencies and design are resolved. Every issue states scope, dependencies, acceptance criteria, tests, and evidence.
- Prefer small PRs with targeted regression tests and review. No release from a speculative implementation, and no weakening tests to hide failures. Link exact commit, PR, CI and reviewed evidence; negative hardware results are useful, not failures to hide.
- Keep a compatibility matrix and a dated, sanitized experiment log alongside the code once M1 is under way. Record physical behavior and unanswered questions as distinct items.
- Be explicit about external dependencies, blockers and decisions needing the owner. Do not repeatedly retry unsafe or disruptive tests. Request human assistance when the physical display, network configuration, or a genuine acceptance blocker requires it.
- Maintain this document as scope evolves. Check off only verified completion in issue #2. No dates are promised: additional capability and safe ordinary-LAN routing remain gating uncertainties.

**Next actions:** complete v0.2.0 package publication and the owner upgrade smoke; prioritize [ordinary home Wi-Fi (#39)](https://github.com/superdingo101/ha-flightwall-display/issues/39) for v0.3.0. Investigate intermittent hostname warnings and collect additional early-access evidence, including natural CA rotation without forcing the live CA and longer operation. Preserve the documented pre-rotation rollback boundary. Continue optional hardware research in [issue #1](https://github.com/superdingo101/ha-flightwall-display/issues/1). User backup operations are outside project scope; document protected volume data and preservation.
