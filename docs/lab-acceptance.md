# M2 laboratory alpha — acceptance checklist

> Historical laboratory record: statements about pending tests describe that experiment's original checkpoint. For current rc.2 results and open limitations, see [development status](development-status.md) and [installation](compose-install.md).

> **Historical fixed-diversion lab checklist.** The owner subsequently confirmed the visual message lifecycle; [development status](development-status.md) and [hostname physical acceptance](hostname-physical-acceptance.md) record later results. The original checklist below retains the pre-test status and earlier temporary instructions for reproducibility, not current supported installation instructions. Do not run these earlier snapshots concurrently with the standard companion; use [companion packaging](companion-packaging.md) for a separately authorized bounded trial.
**Draft, not physically accepted.** Target Mini firmware 4.2.6 / app 5.2.0.
This executable slice is separated from the proposed architecture review (#4).
It is not permission to deploy a persistent interceptor or alter production HA.
No physical display, router, Backup host or production instance was touched
during implementation. Test data and tokens in automated tests are invented.

## Run automated tests

Use Python 3.12 for standalone bridge tests and Python 3.14.2 for HA tests.
The two HA requirements files are exact Linux/Python 3.14 dependency snapshots
of the tested environments. They intentionally use the legacy framework for
2026.7.4 with compatible habluetooth 6.26.5, and the official framework for
2026.12.3 with habluetooth 7.2.1. They are test-only, not HA runtime requirements.
Use a separate venv for each. Home Assistant must be imported before pytest
discovers plugins in these environments to preserve HA's HTTP client alias setup.

```bash
python -m venv /tmp/flightwall-ha-test
source /tmp/flightwall-ha-test/bin/activate
python -m pip install -r requirements/ha-2026.7.4.txt
python -m pip check
PYTHONPATH=.:bridge python -c 'import homeassistant; import pytest; raise SystemExit(pytest.main(["tests/ha", "-q"]))'
```

Repeat using a fresh venv and requirements/ha-2026.12.3.txt. Tests use a real HA
runtime, local fake device polling, and no Internet or real HA state.

## Stage A — disposable loopback lab, no FlightWall connected

Run below as an unprivileged user on a disposable Linux host with Python and
venv available. Launch from the repository root; it creates an ephemeral
private token and config and starts separate listeners for 10 minutes.
No sudo, firewall, DNS, vendor or router changes. Use separate terminal/session
for normal simulator requests. Stop with Ctrl-C or wait for timeout.

By default the control API is also loopback-only. For HA on a separate
machine or namespace, set CONTROL_IP to an **existing** private IPv4 address
of the bridge host reachable by that disposable HA instance over your trusted
LAN. The following block creates a short-lived CA and IP-SAN server certificate
for that endpoint using OpenSSL. It deliberately leaves the simulated device
listener on loopback. Do not use port forwarding or open firewall rules for
this test. If there is no appropriate existing route, use a same-namespace lab.

```bash
(
  set -eu
  umask 077
  PYTHONPATH="$PWD/bridge"; export PYTHONPATH
  CONTROL_IP=127.0.0.1  # Change only for a separate disposable HA host
  export CONTROL_IP
  LAB="$(mktemp -d)"
  export LAB
  trap 'rm -rf -- "$LAB"' EXIT
  python -m venv "$LAB/venv"
  "$LAB/venv/bin/python" -m pip install -r bridge/requirements-prototype.txt
  "$LAB/venv/bin/python" - <<'PY'
import ipaddress, json, os, secrets, subprocess, uuid
from pathlib import Path
root = Path(os.environ["LAB"])
control = ipaddress.IPv4Address(os.environ["CONTROL_IP"])
allowed = [ipaddress.IPv4Network(net) for net in
           ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
if not any(control in net for net in allowed):
    raise SystemExit("Use an existing private IPv4 address")
token = root / "token"
token.write_text(secrets.token_urlsafe(32))
config = {
    "display_id": str(uuid.uuid4()), "label": "FlightWall Lab",
    "device_source": "127.0.0.1", "token_file": str(token),
    "control_bind": str(control), "control_port": 18081,
    "device_bind": "127.0.0.1", "device_port": 18080,
}
scheme = "http"
if not control.is_loopback:
    # All keys and files remain in the owner-only temporary directory.
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", "ca.key", "-out", "ca.pem", "-days", "1",
            "-subj", "/CN=FlightWall Disposable Lab CA",
            "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash")
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-keyout", "server.key", "-out", "server.csr",
            "-subj", "/CN=FlightWall Disposable Lab")
    (root / "server.ext").write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectKeyIdentifier=hash\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        f"subjectAltName=IP:{control}\n"
    )
    openssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem",
            "-CAkey", "ca.key", "-CAcreateserial", "-out", "server.pem",
            "-days", "1", "-sha256", "-extfile", "server.ext")
    openssl("verify", "-x509_strict", "-purpose", "sslserver",
            "-verify_ip", str(control), "-CAfile", "ca.pem", "server.pem")
    config.update(tls_cert=str(root / "server.pem"), tls_key=str(root / "server.key"))
    (root / "ca.key").unlink()
    scheme = "https"
    print("Public CA certificate file:", root / "ca.pem")
(root / "config.json").write_text(json.dumps(config))
print(f"Control URL: {scheme}://{control}:18081")
print("Private token file:", token)
PY
  "$LAB/venv/bin/python" -m flightwall_bridge --config "$LAB/config.json" --duration 600
)
```

If testing using HA, copy only custom_components/flightwall_display into a
**disposable HA** configuration directory, preserving local ownership and
existing configuration. Restart that disposable HA only. In Settings →
Devices & services → Add integration, find FlightWall Display. The endpoint
above is valid **only if HA and the bridge share the same network namespace**.
Containers usually do not. With the HTTPS option above, paste the full public
PEM from ca.pem (including BEGIN/END CERTIFICATE) into the optional Trusted CA
certificate field. Never paste a private key. Trust is scoped to this entry;
IP-SAN and expiration validation remain enabled. The token must be entered
privately; do not paste it into chat, logs, or public configuration. If using
a separately provisioned CA already trusted by HA, leave the optional CA field
blank. Do not disable certificate verification, publish the ports, or send the
token over LAN HTTP. An owner-managed authenticated
tunnel bringing the control endpoint to HA loopback is another option but
must be independently assessed. No token should be posted in logs or GitHub.

In Developer Tools → Actions, select flightwall_display.show_message and the
enrolled device. Example data (replace with the actual local registry ID):

```yaml
action: flightwall_display.show_message
data:
  device_id: YOUR_DISPOSABLE_HA_DEVICE_ID
  line1: Garage closed
  line2: Dinner at 6pm
  duration: 60
```

Example with an HA template; substitute an existing entity and restrict the
result to the supported alphabet and width. HA automatically converts lowercase
ASCII letters to uppercase before sending to the bridge. Unsupported characters
and overlong lines are still rejected rather than silently changed or clipped:

```yaml
action: flightwall_display.show_message
data:
  device_id: YOUR_DISPOSABLE_HA_DEVICE_ID
  line1: "{{ 'Garage ' + states('sensor.example_garage') }}"
  duration: 60
```

Simulate a device poll locally, in another terminal on the bridge host:
```sh
curl --silent --fail --max-time 5 -X POST http://127.0.0.1:18080/v2/flights -o /dev/null
```
Before a poll, the Device contact binary sensor should be off; after a poll
it should turn on (refresh interval 10 seconds). Desired local state should
be message after the action and idle after expiry/clear. Revision numbers show
whether the bridge has completed serving that revision to a local client,
not whether the physical panel rendered it. After 35 seconds without a
successful poll, contact should turn off. After listener timeout the HA
entities should become unavailable. Recreate the temporary lab and use a
fresh enrollment rather than expecting messages to survive restart.

## Stage B — physical acceptance (pending owner, not automated here)

Do not start the physical test without reviewing current host/network,
device association, profile, and a separately expiring device-specific
routing rollback. The earlier RAM-only test runner provides observations,
not a durable or validated production routing mechanism. The device listener
must be reachable only by the owner's enrolled device. Provision the bridge
on the appropriate local host and separate private control link. Verify
rollback on process failure and listener timeout before enabling diversion.
Do not set network-wide DNS interception or intercept HTTPS. Do not capture
or replay vendor credentials.

Record the starting layout/speed and restore them if changed. Test:
- [ ] Physical screen matches HOME ASSISTANT plus both HA action lines, including
      mixed-case HA input rendered in uppercase.
- [ ] Exactly 20 characters on each full row, particularly Aircraft type.
- [ ] Empty optional line is visually blank (not N/A).
- [ ] Replacing the message appears within a normal device polling cycle.
- [ ] Clear and expiry show the ordinary local no-flight clock.
- [ ] HA template entity updates displayed from a new action.
- [ ] HA unavailable/recovery and bridge crash do not leave diversion active.
- [ ] Independent diversion removal restores ordinary flights and logs show no
      residual rules. Normal upstream flight operation is visually confirmed.
- [ ] Existing official mobile app remains functional; no firmware modifications.

Physical timing, connection behavior, row width, identity caching, actual TLS
connectivity and rollback remain unverified for this implementation.

## Beyond this alpha

1. Controlled local/home-only display and event-triggered HA templates.
2. Optional relay preserving ordinary upstream flights, inserting independent
   synthetic local records in the rotation. Before implementing live forwarding,
   separately validate service authorization, request scope, no secret retention,
   payload compatibility and fail-open behavior. Do not reroute all traffic.
3. Hybrid row/slot overrides on copies of flight records, preserving genuine
   flight identity, remaining fields and existing logos; no change to upstream.
4. Optional icons (MDI names) and per-entity/state text colors: currently only
   built-in airline logo selection and color pixels are demonstrated. Arbitrary
   icons and configurable text color/font/size are not established by the tests.
   Do not emulate branding as custom HA icons or promise unsupported rendering.
5. Additional profile mapping, punctuation/glyph testing, multiple displays,
   scheduled/priority message queue, diagnostics, safe cumulative tests and
   HACS packaging only after acceptance.

The actual implementation currently deliberately does not relay flights or
alter live data. Working local-only delivery is a prerequisite, not a substitute
for the eventual seamless mixed mode.
