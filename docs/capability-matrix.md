# Mini capability matrix — hardware research checkpoint

> **Hardware evidence and v0.2.0 boundaries.** Earlier fixture experiments establish field-level feasibility; later owner-confirmed HA tests establish the supported three-row profile and message lifecycle. See [development status](development-status.md) for dated results and [installation](compose-install.md) for the exact supported layout. Other research results are not supported features.

Tested device: stock FlightWall Mini firmware 4.2.6, app 5.2.0, one owner-authorized device. This is experimental; no public vendor API or other firmware/hardware compatibility is established. References: [protocol observations](protocol-observations.md), [#1](https://github.com/superdingo101/ha-flightwall-display/issues/1), [roadmap](roadmap.md). Status distinguishes hardware experiments from the currently supported profile.

| Capability | Evidence status | Limits / implementation decision |
| --- | --- | --- |
| Airline text | Physically verified | Full `al_name` in tested No Logo profile; alternate short-title fallback not independently characterized. |
| Callsign | Physically verified | Text including colon observed; field-specific length/glyph rules still open. |
| Registration | Physically verified, restricted | `REG123` rendered, `OUT:64F` fell back to callsign; reject arbitrary values pending characterization. |
| Aircraft type | Physically verified | `ac_name` drives tested human-readable field; precise fallback/length limits TBD. |
| Origin | Physically verified | `orig` rendered a 20-character case; not a guarantee for every title, glyph or geometry. |
| Destination | Physically verified | `dest` renders text; 10-character split slot can ellipsize. |
| Route | Physically verified, composed | Two airport codes form a hyphenated display; not an independent arbitrary string channel. |
| Altitude | Physically verified, numeric | `alt_b` used when both altitude fields supplied; meters converted to abbreviated ft at tested magnitudes. |
| Speed | Physically verified, numeric | `vel` m/s → whole mph. |
| Track | Physically verified, numeric | `trk` deg → whole degrees. |
| Vertical rate | Physically verified, numeric | `vr` m/s → whole signed fpm. |
| Empty slots, same field repeated | Physically verified | Firmware layout controls geometry and aliasing; blank value handling distinct from Empty slot. |
| No Logo geometry | Physically verified | Three full rows (1, 3, 4), two split rows (2, 5); app reports 10 chars per row-2 half and the owner confirms 20 chars per full-width row. |
| Default logo geometry | Physically verified for tested mappings | Logo beside upper rows, full-width lower rows; not exhaustive across all presets/fields. |
| Other layout presets | Unverified | No general claim about Technical or other models. |
| Independent synthetic response | Physically verified | Complete local record with known schema and omitted opaque metadata rendered. No raw captures required; minimal schema and all session compatibility unknown. |
| Message change / repeated refresh | Physically verified short sessions | No configuring interruption in established sessions; polling about 10 s, three-minute test passed. No tight arbitrary timing or 24-hour claim. |
| Multiple synthetic frames | Physically verified | Three-record A → HA → B order at configured 3 s dwell observed; no independent arbitrary timing guarantee. |
| Genuine live-feed mixed rotation | Unverified | Synthetic simulation only; authorized real-feed path and scheduling still open. |
| Hybrid recorded-flight override | Physically verified for one combination | Default logo layout destination row changed; rest of rendered record/logo preserved; genuine live feed, field aliases and restoration require tests. |
| Stock logo selection | Physically verified | Known values of `al_code` select matching existing graphic; unknown tested code gave generic aircraft silhouette; not arbitrary graphic upload. |
| Custom logo / MDI | Unverified | No supported arbitrary graphics source or upload identified; no asset modification or distribution. |
| Text colors/fonts/sizes | Unverified | No corresponding UI settings observed; multicolor stock graphics do not prove text control. |
| Stock settings changes | Owner observed | Both display speed changes triggered Configuring about 10 s after app accepted value; port-443 traffic correlated, contents not established. |
| Independent automatic layout apply/restore | Unverified | Manual existing geometry only; separate rapid content changes from configuration changes. |
| Cold start | Physically verified with qualification | Configured device reached local synthetic response after ~124 s, with other stock connectivity still available; offline provisioning/boot not established. |
| Explicit empty-response clear | Physically verified | One HA frame rendered ~10 s, then repeated empty records produced configured clock; live flights returned after scoped rollback. No exact timing guarantee. |
| Dynamic TTL / disconnected behavior | Verified for scoped cases | Physical expiry, clear, replacement, late first poll and pending cancellation passed; HA restart and bounded outages have acceptance evidence. Stale screen/cache while disconnected and exact rendering timing remain unknown. |
| Reversible on-demand routing | Physically verified on dedicated gateway | Owner observed normal flight recovery after clear/expiry and controller failure in the Compose deployment. Broader networking and independent installation remain open. |
| Three-line local No Logo profile | Physically verified | HOME ASSISTANT or custom heading (up to 14 supported characters), two 20-character message rows, both split rows empty. Empty aircraft name displays N/A; single ASCII space intentionally blanks row 4. |

## Supported minimum and remaining research

The [exact No Logo layout](compose-install.md#prepare-the-display) is the only supported profile. v0.2.0-rc.1 physical acceptance established custom headings, bounded delivery and cancellation, and return to flights. Earlier owner acceptance established both full message rows, case normalization and optional-line blanking. See [compatibility](compatibility.md) for firmware, HA and gateway evidence. Other glyphs, field/preset mappings, long-duration behavior, independent layout switching, graphics/colors and live mixing remain research in [#1](https://github.com/superdingo101/ha-flightwall-display/issues/1). Do not infer general compatibility from stock-device experiments.
