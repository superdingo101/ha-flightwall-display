# Release checklist

The GitHub release and matching three companion images form one versioned deployment. An early stable-version release is not a claim of v1.0 readiness, catalog listing, or general hardware compatibility.

## Before tagging

- Check the README, installation/upgrade/disable instructions, changelog, compatibility, security and evidence records against the intended version; reconcile open issues and superseded PRs.
- Preserve the exact reviewed candidate evidence. Repeat physical tests only when a relevant behavioral change, defect, or missing release-specific acceptance requires it.
- Verify the integration manifest version and release notes match the intended tag. Complete exact-head Codex review, resolve actionable review threads, and require all main workflows to succeed on the exact commit.
- Keep the GitHub release as an unpublished draft until package verification. Tag only the reviewed, tested source commit; never tag an unreviewed branch or publish using moving `main` or `latest`.

## Tag and package verification

The [Companion images workflow](../.github/workflows/companion-images.yaml) runs on version tags. After the authorized tag is created, require its workflow to pass. Verify that the three GHCR images (`flightwall-bridge`, `flightwall-routing`, `flightwall-certificates`) have the exact version, amd64 and arm64 manifests, and source/revision labels matching the tag. Record immutable digests and verify anonymous pulls. Do not move a published tag or replace a released image in place; correct a problem with a new version.

Only publish the GitHub release when package verification succeeds. Include the matching installation and upgrade links, known limitations, the source revision, and precise acceptance scope. Do not claim a physical live-CA rotation, physical rollback, independent installation, or general Wi-Fi compatibility based on synthetic CI.

## After publication

For an existing installation, use the [upgrade guide](compose-install.md#upgrade-from-v010-or-v020-rc1) while preserving enrollment, all named volumes, HA config and the original network values. Check the shipped image revision and TLS/registration health; show one short message and verify ordinary flights resume. This shipping-version smoke is not a repeat of the broader RC acceptance suite. Do not force the live CA to rotate. Users manage backups; never delete volumes or re-enroll as an ordinary update step. Record observed results on the relevant issue, then proceed with the next roadmap priority.
