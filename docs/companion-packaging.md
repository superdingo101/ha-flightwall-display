# Companion container packaging — draft acceptance phase

This increment implements the long-running service entry points and builds the
companion's two containers. It is **not yet a supported installer or release**.
Do not run this Compose project on a real gateway until the enrollment,
certificate, scoped rollback and on-device acceptance gates are completed.
The earlier bounded test scripts remain finite by default.

## Runtime boundaries

The bridge uses the accepted profile, state machine, TLS control API and
HTTP device listener. It runs as UID/GID 65532, without Linux capabilities,
with a read-only root filesystem and read-only credentials. Explicit
`--service` selects signal-controlled lifetime instead of the lab timeout;
it starts with a fresh idle epoch, never restoring old message content.

The separate controller uses the same authenticated status client and scoped
hostname resolution, and maintains only the previously tested short kernel
leases. It needs root plus NET_ADMIN in the gateway's network namespace;
host networking is **not** an isolation boundary for that capability.
It does not use privileged mode, the Docker socket, or write host networking
configuration. Configuration and CA files are read-only in the container.
The only writable host directory contains a random ownership ID created and
synced before the first nft transaction (no credentials or messages).
The table name and marker are derived from that ID. A restart verifies the
exact recorded marker before removing its own stale table; ambiguous or other
lab tables cause refusal, not broad cleanup. Graceful exit deletes the
owned table; a killed process leaves at most a five-second target set for
new flows, subject to device retry/conntrack behavior. Never flush conntrack.

The shared Linux abstract-socket guard coordinates current finite and
persistent controller entry points without mounting the host /run or Docker
socket. The existing finite launcher still uses its previous file lock as
well. **Do not run any earlier snapshot, fixed-diversion script or standalone
manual firewall experiment while staging or running the companion.** Older
snapshots do not participate in the new guard. Reserve the enrolled device's
address and use a dedicated, explicitly authorized ingress. The controller
supports only IPv4 and the accepted vendor hostname; it neither intercepts
TLS nor forwards, reads, stores or rewrites real flight responses.

## Compose configuration contract (for installer development)

The provided `deploy/compose.yaml` has image references only. The future
installer will stage a root-owned absolute directory, separate from the
existing laboratory installation. Its layout is:

| File/directory | Ownership | Mode | Container |
| --- | --- | --- | --- |
| bridge/ | root | 0755 | bridge, read-only |
| bridge/bridge.json | root | 0444 | bridge |
| bridge/cert.pem | root | 0444 | bridge |
| bridge/key.pem, bridge/token | 65532 | 0600 | bridge |
| routing/ | root | 0700 | routing, read-only |
| routing/routing.json, routing/token | root | 0600 | routing |
| routing/ca.pem | root | 0444 | routing |
| state/ | root | 0700 | routing, read-write |

The bridge JSON retains the existing enrollment, exact private listener
addresses and ports and contains absolute **container** paths for its token,
certificate and key under /config. The controller JSON uses the existing
Settings keys, the exact same display ID, the dedicated ingress and device
address, and `api_hostname: api.theflightwall.com` (JSON string);
its token and CA paths are /config/token and /config/ca.pem. Token copies must
match but remain separately owned. The CA signing key never belongs in
either container. Bind sources must already exist; Compose must not
auto-create them. No port publishing; explicit private-address bind persists.
The two services share a version, limit log growth and restart unless stopped.
Staging must **not** start them; explicit authorized startup and an
independent rollback are separate installation steps.

## GitHub image pipeline

The Companion images workflow builds natively on Linux amd64 and arm64,
uses the shared lab-compatible Python base digest and locked Python runtime
versions, and installs routing tools at image build time. The image build
context excludes the workspace, credentials, uploads, tests and caches.
CI verifies Compose expansion, the actual unprivileged bridge with invented
loopback TLS/MessagePack traffic, graceful shutdown/restart, and controller
ownership recovery with NET_ADMIN in a Docker **network-none** namespace.
Existing regression and kernel tests remain in the Laboratory tests workflow.
OS package resolution currently uses Debian bookworm repositories; full
reproducible OS dependency locks and software bill of materials are future
release hardening, not a claim made by this draft.

No PR or normal branch push publishes images. Candidate publication is
restricted to the project repository and an explicit rc tag, for example
`v0.1.0-rc.1` pushed by the authorized owner after exact-head review. Tag
creation triggers the candidate build even before the workflow exists on
the default branch; manual dispatch at an rc tag is also supported once
the workflow is available on the default branch. Do not create a candidate
tag before approval. The separate write-permission job
loads exactly the two tested archives from each architecture, checks
architecture and source commit labels, pushes per-run staging images, then
creates paired multi-architecture candidate tags in GHCR by digest.
It refuses existing candidate tags. A partial registry failure must be
reviewed and a new approved candidate used; there is no transactional
two-package tag update. Stable release publishing is deferred pending actual
permanent installation acceptance. After publication, the owner must verify
both public pull permissions, exact manifest digests, and a pull-only
installation with matching Compose/configuration files before users are told
to use them. No GitHub credentials should be necessary to pull a public
release. None of these packages is assumed to exist yet.

## Remaining work before installation

- Staged installer: validate gateway scope, config ownership and paths, TLS
  certificate/CA rotation, existing enrollment migration, space and ports;
  preserve original files/container, stage without starting, and verify rollback.
- Exact-head review and CI on all targets; verify anonymous candidate pulls
  by exact version/digest. Review OS image dependency and release integrity.
- Bounded Compose physical acceptance with independent rollback, process kill
  recovery and documented disable/uninstall. Then explicitly approved reboot
  with local recovery access, longer soak, and production HA decision.
