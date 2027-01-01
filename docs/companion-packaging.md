# Companion container packaging — draft acceptance phase

> **Historical v0.1.0-rc.1 bounded-trial packaging record.** The host installer and procedures below are retired for new installations; remaining gates describe this earlier checkpoint. Use the current [three-service Compose guide](compose-install.md) and [acceptance evidence](development-status.md). Do not run this installer alongside the current companion.

This increment implements the long-running service entry points and builds the
companion's two containers. It is **not yet a supported installer or release**.
Only use the explicitly authorized bounded standard trial described below
for physical acceptance after reviewed candidate publication and staging.
Never start the raw Compose project directly on a real gateway; permanent
activation and on-device acceptance are still gated. The earlier bounded
test scripts remain finite by default.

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

The provided `deploy/compose.yaml` has image references only. The separate staging tool
creates a root-owned absolute directory, separate from the
existing laboratory installation. Its layout is:

| File/directory | Ownership | Mode | Container |
| --- | --- | --- | --- |
| bridge/ | root | 0755 | bridge, read-only |
| bridge/bridge.json | root | 0444 | bridge |
| bridge/tls/ | root | 0755 | bridge |
| bridge/tls/cert.pem, bridge/ca.pem | root | 0444 | bridge |
| bridge/tls/key.pem, bridge/token | 65532 | 0600 | bridge |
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
The two services share a version and limit log growth. The current trial Compose
contract deliberately disables automatic restart and gives the controller a
finite runtime independent of the host rollback timer.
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

## Stage-only installer (candidate development)

`deploy/stage.py` is a separate, reviewed-source command, not a running service.
It needs Python 3 (standard library), OpenSSL, Docker Compose, `ip` and `nft`
on the Linux gateway. It creates a **new** root-private directory, normally
`/var/lib/flightwall-display`; it refuses to replace an existing directory.
It requires explicit ingress, device and control addresses, distinct private
subnets, correct local routes and available private listener addresses. Reserve
the device IP before use. The optional existing laboratory migration checks
the stopped original host-network container and its existing `/lab` mount,
reads the bounded flat token file and original configuration, and requires
matching device and gateway addresses and ports. The new root must be
completely separate from the original mount (neither equal to, inside, nor
an ancestor of it); path aliases are rejected before any staging. This
keeps the new CA signing key outside the old container mount. Migration
preserves the UUID and credential without writing to the original directory. This does not validate
live vendor traffic, and staging is not authorization to run the services.

The laboratory CA and leaf originally expired after 24 hours. Staging creates
an independent local RSA CA (five years) and IP-SAN server leaf (one year),
validates the chain and control IP, and retains the CA key in `pki/ca.key`
mode 0600 outside both container mounts. The bridge key and token belong to UID
65532; the controller gets a separate root-private token and the **public** CA.
Back up the root-private PKI and enrollment securely. Never put the CA key or
an enrollment token in GitHub, shell logs, a Compose environment variable or a
chat. A new CA means the HA entry must be reconfigured to trust the new public
CA before it can connect. Preserving the display UUID permits the existing HA
entry and automations to survive this trust change. A private CA is trusted only
for this integration, not installed into the host system trust store. A
supported offline leaf renewal/CA rotation command is described below.
Activation/restart acceptance is still necessary before general release; do
not keep a certificate past its expiry.

The tool also copies the exact reviewed Compose file and creates `.env` with
only the explicit candidate version and the absolute configuration root. It
never runs Compose pull/up, edits network rules, replaces the original bridge,
creates a system service, or contacts the vendor. Inspect the resulting staging
layout and verify anonymous exact-image pulls before requesting an explicitly
authorized bounded activation with independent rollback. Do not run commands
from this draft on a real gateway until the matching review is complete.

## Bounded standard Compose activation (reviewed candidate only)

This is the next acceptance stage, **not a permanent installation**. The only
supported lifecycle root for this trial is `/var/lib/flightwall-display`.
After an explicitly approved candidate is published and the exact matching
source is obtained, stage first using the standard stage-only command above.
For the existing test enrollment, use the stopped lab bridge migration option;
the old container and config stay untouched. Verify the new public CA
fingerprint and reconfigure only the disposable HA enrollment to trust it.

The single lifecycle command takes the release's full source commit and both
published multi-architecture manifest SHA-256 digests (from the candidate
publication summary; never guess or look up “latest”). The staged version
tag selects the pair. Example **template**, not runnable until those values
are approved:

```sh
sudo python3 -B -E -s deploy/companion.py trial \
  --revision REVIEWED_SOURCE_SHA \
  --bridge-digest sha256:REVIEWED_BRIDGE_MANIFEST \
  --routing-digest sha256:REVIEWED_ROUTING_MANIFEST \
  --seconds 900
```

The tool revalidates network/listener scope, staged permissions, TLS and
absence of competing containers and routing tables. It pulls both tagged
prebuilt images; no local image build is performed. Exact expected manifest
digest, revision label and native architecture must match before creation.
The authenticated live TLS probe uses the staged CA, IP SAN, exact leaf
fingerprint and enrolled display ID. The idle controller must have established
its own table with no target lease. No HA actions or synthetic messages are
sent by the installer itself.

A root-private transaction receipt in
`/var/lib/flightwall-display-lifecycle/trial.json` and a transient systemd
rollback timer are installed **before** containers can be created. The timer
starts counting before creation, so allow startup time within the trial.
Containers have restart disabled; the controller also has its own finite
lifetime (measured from controller start), including when Docker cleanup
cannot complete. The renewal timer is started only after the verified live
bridge and idle route; it is not enabled for boot. Root-owned verified host
maintenance files and unit definitions are retained for reuse.

Use the disposable HA automation to check message display, replacement,
expiry and explicit clear. Verify normal native flight API exchanges after
each idle transition and after rollback. An authenticated status probe, an
empty routing set and HTTP success do not establish what appeared on the
screen. If testing renewal, deliberately force an early leaf replacement with the same scoped
lifecycle command (while sufficient trial time remains):

```sh
sudo python3 -B -E -s /usr/local/lib/flightwall-display/companion.py renew
```

This validates the recorded trial under the lifecycle lock and hands off to
the shared certificate transaction lock. If an automatic or manual renewal
is running, rollback can stop routing first, then wait for the certificate
lock before stopping the bridge. If the wait cannot complete, the receipt remains for recovery,
and the bounded controller no longer renews diversion leases.

For status or early stop, the same installed command is used:

```sh
sudo python3 -B -E -s /usr/local/lib/flightwall-display/companion.py status
sudo python3 -B -E -s /usr/local/lib/flightwall-display/companion.py stop
```

Stop and deadline rollback remove only exact project containers matching the
recorded image IDs, service labels and bind mounts. The controller is stopped
first; its table is removed only with the persisted owning marker verified.
The renewal timer is stopped, its active check allowed to finish, then the
bridge is removed under the certificate transaction lock. No image, enrollment, CA key, old lab service, other
container, unrelated nft table or conntrack entry is removed. A stale timer
with a different transaction ID is a no-op. A reboot abandons the trial
because neither container restarts and the renewal timer is not enabled;
use the same stop command to reconcile any retained receipt/stopped containers.
If cleanup cannot be verified, retain the receipt and inspect the exact
units and containers; do not assume success or manually delete credentials.
A blocked Docker daemon may prevent removal; the independent bounded
controller lifetime and short kernel leases limit routing even then, but do
not guarantee the immediate disappearance of existing connection mappings.
Do not run old lab scripts, manual Compose commands, standalone timer
installation, or offline maintenance concurrently with the lifecycle.

The normal install will eventually explicitly enable restart and renewal only
after bounded physical acceptance. Upgrade/uninstall removal of retained host
files and permanent reboot acceptance are separate, still outstanding gates.

## Certificate maintenance (offline, reviewed-source tools)

The certificate files live on the gateway, **outside the container images**.
Do not copy certificates or keys into the images or build context. The signing
CA key is root-only and is not mounted into either service. The public CA
stored in HA is scoped to the integration. Routine leaf renewal keeps that
same CA and the same enrolled device, addresses, token and UUID, so no HA
reconfiguration is required. A CA replacement changes trust and requires a
one-time HA **Reconfigure** using the same endpoint/token and the new public
CA PEM after the companion is started; do not delete the HA device or change
the UUID. Compare the public CA SHA-256 fingerprint via a trusted local
channel. Never send the key or token to GitHub or paste them in logs.

The reviewed `deploy/certificates.py` and `deploy/stage.py` must be together
in the release tools directory. The former has no third-party Python
dependencies. The examples below describe the maintenance contract; these
are **not instructions to start the draft companion on Backup**. Run status
as root on the standard staged configuration:

```sh
sudo python3 deploy/certificates.py status
```

Status is read-only, including while services run. It prints public
fingerprints, validity dates, a 30-day leaf renewal indicator and a CA rotation
indicator (366 days remaining is the conservative cutoff for signing a new
365-day leaf). An expired chain returns a nonzero status. Inspect status
regularly and monitor the HA TLS diagnostics. Daily automated leaf renewal
is described below; CA rotation is intentionally never unattended.
The initial five-year CA and one-year leaf are locally generated; the
gateway clock must be correct.

### Automatic leaf renewal (after activation)

The standard layout includes a root-owned `bridge/tls/` directory mounted
through its **parent** `bridge/`, not a single-file mount. Both files are
replaced together by a same-filesystem atomic directory exchange. The CA's
public certificate is also available to the unprivileged bridge; the signing
key is never mounted. Each new TLS handshake uses the last fully validated
generation, including numeric IP clients. The bridge validates a candidate
with a real in-memory TLS handshake against the local CA and enrolled IP
before replacing its SSL context; invalid material leaves the existing
context usable. Existing TLS connections and in-memory message state survive.

After the **separately approved** standard Compose activation, the reviewed
release's host installation command is:

```sh
sudo python3 deploy/install_renewal.py
```

This installs only root-owned maintenance tools and the systemd service/timer,
then enables a daily check with a randomized delay of up to 30 minutes.
It requires authenticated HTTPS from the already-running standard bridge.
It does not start or stop containers, alter routing, or enable the companion.
The forthcoming standard activation lifecycle should call this as its final
successful step; stage-only installation never enables the timer. No local
image build, ACME account, public DNS, or additional container is required.

Routine checks are no-ops until the one-year leaf has 30 days or less
remaining. Before changing anything, the host helper verifies the existing
leaf, CA, scope and authenticated bridge status. It prepares a complete new
leaf/key in a private sibling, verifies the new certificate and key pairing,
and exchanges only the TLS subdirectory. An independent fresh authenticated
HTTPS connection must present the exact new leaf and unchanged bridge epoch.
If verification fails, the previous pair is restored and reverified. The
helper never sends a display action or diverts traffic. A stopped or
unreachable companion is not started by the timer; a due check fails safely
until it is available. An already expired leaf needs offline repair.

Inspect the timer or request a deliberate early renewal (only on an activated
and reviewed installation):

```sh
sudo systemctl list-timers flightwall-certificate-renewal.timer
sudo journalctl -u flightwall-certificate-renewal.service -n 30 --no-pager
sudo /usr/bin/python3 -B -E -s /usr/local/lib/flightwall-display/renewal.py --force
```

HA exposes server-certificate and CA expiration timestamps and a TLS health
diagnostic (healthy, renewal due, CA rotation due or reload failed) for a
reload-capable bridge. They describe the currently loaded credentials, not
proof that the host timer is enabled. A disconnected bridge is unavailable.
An earlier lab bridge without TLS diagnostics still works. The revised
stage layout is pre-release; earlier staged draft layouts are not accepted
by these tools. Original lab enrollment migration remains supported.

An interrupted renewal can leave a private sibling named
`<root>.leaf-renewal-pending`. On the next run the helper verifies the active
leaf against the running service before retiring the pending generation.
If the active pair cannot be verified but the retained leaf is actually
being served, it can restore the retained pair. If neither can be verified,
retain both and investigate; do not delete or publish the recovery files.
For a bounded Compose trial use its lifecycle stop command above; do not
run the standalone timer installer or disable the timer independently. For
a future permanent installation, offline maintenance must first disable the
timer and wait for any in-progress check to finish:

```sh
sudo systemctl disable --now flightwall-certificate-renewal.timer
sudo systemctl status flightwall-certificate-renewal.service
```

The online helper and offline tools share a host certificate-maintenance
lock. Administrators must serialize other lifecycle and filesystem changes.
No automated CA replacement or HA trust change is performed.

### Offline renewal, CA rotation and recovery

Before **offline** mutation, arrange a maintenance window and use the reviewed trial stop command (or forthcoming permanent disable command) to remove the companion Compose
containers (including stopped containers) and verify native routing is
restored. Do not manually start the containers or any lab runner during the
operation. An ordinary Compose restart or stop alone is insufficient. Only
the standard staged directory is supported; do not use these commands on the
original lab root. An explicitly different standard staged location uses
`--root /absolute/staged/path` on every command.

```sh
sudo python3 deploy/certificates.py renew
```

If the leaf has more than 30 days left, the command is an offline no-op.
`renew --force` is available for early renewal/acceptance testing. A new
leaf and private key are verified against the **existing** CA, IP SAN and
key pairing. An expired leaf can be repaired provided the CA remains valid
for the full new leaf lifetime. When the CA is nearing expiry (or expired),
renewal refuses; an explicit trust-changing operation is required:

```sh
sudo python3 deploy/certificates.py rotate-ca --confirm-ca-change
```

This creates a fresh CA and leaf; both the bridge and controller get a
coherent new TLS generation. It does not change HA automatically or restart
services. After the separately authorized activation, reconfigure HA with
`pki/ca.pem` from the **active** root. A rejected CA or expired certificate
must not be worked around by disabling verification.

Every successful mutation retains the previous generation as a private
sibling `<root>.tls-recovery-XXXXXXXX`. The maintenance command prints
the exact path; the directory is **not** a second installation, and its
.env still points to the active root. Never start Compose from it. The entire
configuration is copied/validated in a private sibling and synced, then a
single Linux `renameat2(RENAME_EXCHANGE)` swaps the two roots atomically
on the same filesystem. Filesystems that do not support this operation
fail without replacing the active tree. The tool rejects links, unexpected
layout, incorrect file ownership/modes, nested mount points, another
container's overlapping mounts, occupied listeners and existing FlightWall
routing tables. It holds the controller's host namespace guard and
rechecks offline conditions immediately before exchange. Administrators must
still serialize all Docker, filesystem and older lab operations themselves;
this is not a lock on arbitrary root processes or Docker.

If a later acceptance check fails, keep the services removed and use
the exact printed recovery path:

```sh
sudo python3 deploy/certificates.py rollback --from-backup /var/lib/flightwall-display.tls-recovery-XXXXXXXX
```

Add `--confirm-ca-change` if the selected generation changes HA trust.
Recovery refuses expired or mismatched certificates/keys or a different
enrollment/scope. It restores **only** TLS material, preserving current
Compose/version, configuration, token, and routing owner state. It also
retains the pre-recovery generation. If a crash or failed syscall occurs at
exchange, retain both trees; inspect the active status and public fingerprints
before deciding which valid credential to restore. The same path may hold
the prepared or previous generation depending on exactly when interruption
occurred. Never assume that an interrupted command completed; no automatic
recovery activation occurs.

Both retained and active directories contain private keys and enrollment
credentials. Keep them root-private, outside all runtime mounts, and include
them only in appropriately protected backups. Once an actual restart and HA
trust check succeed, securely retire unneeded recovery generations under
the owner's backup policy. No automatic deletion of offline recovery snapshots, CA re-trust or
container restart is performed. The bounded trial lifecycle is implemented; permanent activation and
on-device maintenance acceptance remain outstanding.

## Remaining work before installation

- Verify stage-only migration on the target gateway after review; execute
  the bounded standard Compose trial including physical certificate renewal/rotation,
  exact manifest pull and automatic rollback. Permanent enable, upgrade and uninstall
  remain separate acceptance gates.
- Exact-head review and CI on all targets; verify anonymous candidate pulls
  by exact version/digest. Review OS image dependency and release integrity.
- Bounded Compose physical acceptance with independent rollback, process kill
  recovery and documented disable/uninstall. Then explicitly approved reboot
  with local recovery access, longer soak, and production HA decision.

