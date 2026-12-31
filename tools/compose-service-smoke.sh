#!/usr/bin/env bash
# CI only. Start ONLY the network-none certificate service using synthetic
# addresses. Never run the host-network services or alter the host firewall.
set -Eeuo pipefail
export FLIGHTWALL_VERSION=v0.0.0-rc.1 FLIGHTWALL_INTERFACE=fwci0
export FLIGHTWALL_DEVICE_IP=10.99.0.42 FLIGHTWALL_LISTENER_IP=10.99.0.1 FLIGHTWALL_CONTROL_IP=192.168.56.10
project="fw-compose-ci-$$"
compose() { docker compose -p "$project" -f compose.yaml "$@"; }
sandbox="$project-net"
display="$project-bridge"
cleanup() {
  docker rm -f "$display" "$sandbox" >/dev/null 2>&1 || true
  compose down --volumes --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT
for component in bridge routing certificates; do
  docker tag "flightwall-$component:ci" "ghcr.io/superdingo101/flightwall-$component:$FLIGHTWALL_VERSION"
done
compose config --format json | python3 -c '
import json, sys
c = json.load(sys.stdin)
s = c["services"]
assert set(s) == {"bridge", "routing", "certificates"}
for name, v in s.items():
    assert "build" not in v
    assert v["image"] == f"ghcr.io/superdingo101/flightwall-{name}:v0.0.0-rc.1"
    assert v["restart"] == "unless-stopped"
    assert v["read_only"] and not v.get("privileged") and "ALL" in v["cap_drop"]
    assert all(m["type"] == "volume" for m in v["volumes"])
assert s["certificates"]["network_mode"] == "none"
assert set(s["certificates"]["cap_add"]) == {"CHOWN","DAC_OVERRIDE","FOWNER"}
assert s["bridge"]["network_mode"] == s["routing"]["network_mode"] == "host"
assert s["bridge"]["user"] == "65532:65532"
assert not s["bridge"].get("cap_add")
assert s["routing"]["cap_add"] == ["NET_ADMIN"]
for name in ("bridge", "routing"):
    assert all(v["source"] != "pki" for v in s[name]["volumes"])
    assert next(v for v in s[name]["volumes"] if v["target"] == "/config")["read_only"]
    assert s[name]["depends_on"]["certificates"]["condition"] == "service_healthy"
assert "--duration" not in s["routing"].get("command", [])
'
compose up -d --wait --wait-timeout 90 --no-build --pull never certificates
# No other service starts; persist credentials and renew only the leaf.
test "$(compose ps --services --status running)" = certificates
rotation_ready=no
for _ in $(seq 1 30); do
  if compose logs --no-color certificates | grep -q 'Certificate rotation: awaiting registration'; then
    rotation_ready=yes
    break
  fi
  sleep 1
done
test "$rotation_ready" = yes
snapshot() {
  compose exec -T certificates python -c '
import hashlib, pathlib
for p in ("/pki/installation/ca.pem", "/pki/installation/identity.json", "/bridge/token", "/routing/token", "/bridge/tls/cert.pem"):
    print(hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest())
'
}
before=$(snapshot)
compose down
compose up -d --wait --wait-timeout 90 --no-build --pull never certificates
test "$(snapshot)" = "$before"
# Start the actual generated bridge configuration, but only inside an
# isolated network namespace with synthetic IPs (never host networking).
docker run -d --name "$sandbox" --network none --cap-drop ALL --cap-add NET_ADMIN \
  --entrypoint sleep flightwall-routing:ci 180 >/dev/null
docker exec "$sandbox" ip addr add "$FLIGHTWALL_CONTROL_IP/32" dev lo
docker exec "$sandbox" ip addr add "$FLIGHTWALL_LISTENER_IP/32" dev lo
docker run -d --name "$display" --network "container:$sandbox" --read-only \
  --cap-drop ALL --security-opt no-new-privileges:true \
  --env FLIGHTWALL_ROTATION_EXCHANGE=1 \
  --mount "type=volume,src=${project}_bridge-config,dst=/config,readonly" \
  --mount "type=volume,src=${project}_rotation-exchange,dst=/exchange" \
  flightwall-bridge:ci >/dev/null
docker exec "$display" python -c '
from pathlib import Path
p = Path("/exchange/.ci-probe")
p.write_text("mailbox permissions verified")
p.unlink()
'
bridge_status() {
  docker exec -i "$display" python - "$1" <<'PYBRIDGE'
import hashlib, json, os, pathlib, socket, ssl, sys, time, urllib.request, uuid
assert os.getuid() == 65532
cfg = json.loads(pathlib.Path('/config/bridge.json').read_text())
token = pathlib.Path('/config/token').read_text().strip()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.load_verify_locations(cafile='/config/ca.pem')
host, port = cfg['control_bind'], cfg['control_port']
base = f"https://{host}:{port}/v1/displays/{cfg['display_id']}"
def call(method, suffix='', data=None):
    req = urllib.request.Request(base+suffix, method=method,
        data=json.dumps(data).encode() if data is not None else None,
        headers={'Authorization': 'Bearer '+token, 'Content-Type': 'application/json'})
    with urllib.request.urlopen(req, context=ctx, timeout=2) as response:
        return json.load(response)
for _ in range(30):
    try:
        status = call('GET')
        break
    except OSError:
        time.sleep(.2)
else:
    raise RuntimeError("bridge did not start")
if sys.argv[1] == 'message':
    assert status['desired_state'] == 'idle'
    call('PUT', '/message', {'epoch':status['epoch'], 'expected_revision':status['revision'],
         'operation_id':str(uuid.uuid4()), 'line1':'COMPOSE CI', 'ttl_seconds':120})
    status = call('GET')
assert status['desired_state'] == 'message' and status['tls']['reload_ok']
with socket.create_connection((host, port), timeout=2) as raw:
    with ctx.wrap_socket(raw, server_hostname=host) as tls:
        digest = hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()
print(status['epoch'], status['revision'], digest)
PYBRIDGE
}
read -r epoch revision peer_before <<< "$(bridge_status message)"
compose exec -T certificates python -m compose_pki --once --force-renew
read -r new_epoch new_revision peer_after <<< "$(bridge_status renewed)"
test "$epoch" = "$new_epoch"
test "$revision" = "$new_revision"
test "$peer_before" != "$peer_after"
after=$(snapshot)
test "$(head -n 4 <<< "$before")" = "$(head -n 4 <<< "$after")"
test "$(tail -n 1 <<< "$before")" != "$(tail -n 1 <<< "$after")"
echo 'Isolated Compose volumes, restart, persistent identity and leaf renewal: PASS'

