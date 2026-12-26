# Development roadmap

## 1. Characterize the stock display protocol

- [x] Verify that a replacement callsign can appear on a real FlightWall Mini.
- [ ] Test text-field rendering, supported characters, length restrictions and empty/missing fields.
- [ ] Investigate icon selection, fixed labels, screen modes, repeated updates and rotation.
- [ ] Record results using sanitized synthetic fixtures and actual display verification.
- [ ] Verify behavior when the bridge is unavailable and confirm normal operation can be restored.

Do not publish real device identifiers, credentials, exact home coordinates, raw captured traffic, or extracted vendor firmware/application files. Do not attempt to enable paid vendor functionality or defeat device access controls.

## 2. Local bridge

Design a minimal, independently configurable service with a versioned authenticated control API, per-device opt-in, validated bounded inputs, timeout handling, and reversible network configuration. Separate device-facing responses from the trusted Home Assistant control API. Do not expose the bridge to the internet or send private Home Assistant content to the manufacturer's endpoints.

Evaluate a safe routing/setup approach that works on supported network configurations; avoid changing unrelated devices' traffic. Document supported deployment options and rollback. The production bridge design and protocol remain provisional.

## 3. Home Assistant custom integration

- Create a UI config flow with connectivity validation and reconfiguration.
- Represent each supported display as a device with stable unique identifiers.
- Provide availability diagnostics and automation actions for tested display capabilities.
- Implement mode switching, sensible limits, and reliable unloading/reloading.
- Use asynchronous I/O and no shell commands, privileged networking or firewall changes inside Home Assistant.
- Make compatibility and protocol capability checks explicit.

## 4. Testing and release

- Add a synthetic protocol test suite and local bridge unit/integration tests.
- Test Home Assistant config flow, entities, actions, failures, privacy boundaries and lifecycle.
- Validate real hardware on the supported firmware versions.
- Establish the supported minimum Home Assistant version through actual testing.
- Complete documentation, setup and rollback instructions; pass Marketplace validation and hassfest.
- Publish a versioned prerelease for opt-in testers; publish a stable release only once acceptance criteria pass.
- Submit to the Marketplace catalog after all applicable publishing requirements are met.

No release is warranted by the initial proof alone.
