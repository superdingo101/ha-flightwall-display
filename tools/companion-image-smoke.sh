#!/usr/bin/env bash
# CI-only: never host networking or host firewall in this test.
set -Eeuo pipefail
work=$(mktemp -d)
name="flightwall-ci-${RANDOM}-$$"
cleanup() {
    docker rm -f "$name" >/dev/null 2>&1 || true
    sudo rm -rf -- "$work"
}
trap cleanup EXIT
phase=fixture
trap 'echo "Image smoke test failed during $phase (line $LINENO)" >&2; docker inspect --format "{{.State.Status}} / exit {{.State.ExitCode}}" "$name" >&2 2>/dev/null || true; docker logs --tail 20 "$name" >&2 2>/dev/null || true' ERR
chmod 755 "$work"
# The standard configuration mounts the bridge parent, not individual TLS
# files. Keep the synthetic signing key on the host, outside the mount.
sudo python3 - "$work" "$PWD/deploy" <<'PYFIX'
import json, os, pathlib, shutil, sys, uuid
from unittest.mock import patch
sys.path.insert(0, sys.argv[2])
import stage
root = pathlib.Path(sys.argv[1])
bridge, pki, candidate = (root / x for x in ('bridge', 'pki', 'candidate'))
for path, mode in ((bridge, 0o755), (pki, 0o700), (candidate, 0o755)):
    path.mkdir(mode=mode)
    path.chmod(mode)
active = bridge / 'tls'
active.mkdir(mode=0o755)
active.chmod(0o755)
stage.generate_ca(pki)
# Loopback is specific to this network-none CI test, not standard staging.
with patch.object(stage, 'private_ip', return_value='127.0.0.1'):
    for path in (active, candidate):
        stage.generate_leaf(pki, path, '127.0.0.1')
        os.chown(path / 'key.pem', stage.BRIDGE_UID, stage.BRIDGE_UID)
stage.write(bridge / 'ca.pem', (pki / 'ca.pem').read_bytes(), 0o444)
stage.write_json(bridge / 'bridge.json', {
    'display_id': str(uuid.uuid4()), 'label': 'CI synthetic',
    'device_source': '127.0.0.1', 'device_bind': '127.0.0.1', 'device_port': 18080,
    'control_bind': '127.0.0.1', 'control_port': 18081, 'token_file': '/config/token',
    'tls_cert': '/config/tls/cert.pem', 'tls_key': '/config/tls/key.pem', 'tls_ca': '/config/ca.pem',
}, 0o444)
stage.write(bridge / 'token', b'a' * 43, 0o600)
os.chown(bridge / 'token', stage.BRIDGE_UID, stage.BRIDGE_UID)
PYFIX
phase=bridge-start
docker run -d --name "$name" --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --mount "type=bind,src=$work/bridge,dst=/config,readonly" \
    flightwall-bridge:ci >/dev/null
check() {
    docker exec -i "$name" python - "$1" <<'PY'
import hashlib, json, os, pathlib, socket, ssl, sys, time, urllib.request, uuid
import msgpack
assert os.geteuid() == 65532
cfg = json.loads(pathlib.Path('/config/bridge.json').read_text())
token = pathlib.Path('/config/token').read_text()
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.load_verify_locations(cafile='/config/ca.pem')
path = '/v1/displays/' + cfg['display_id']
def ctrl(method, suffix='', body=None):
    req = urllib.request.Request('https://127.0.0.1:18081' + path + suffix,
        data=json.dumps(body).encode() if body is not None else None,
        headers={'Authorization': 'Bearer ' + token, 'Content-Type':'application/json'},
        method=method)
    with urllib.request.urlopen(req, context=ctx, timeout=2) as reply:
        return json.load(reply)
def poll():
    with urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:18080/v2/flights',
            data=b'synthetic', method='POST'), timeout=2) as reply:
        return msgpack.unpackb(reply.read(), raw=False)
for _ in range(30):
    try:
        status = ctrl('GET')
        break
    except OSError:
        time.sleep(.2)
else:
    raise RuntimeError('service unavailable')
assert status['tls']['reload_ok'] is True
if sys.argv[1] == 'renewed':
    assert status['desired_state'] == 'message'
    assert poll()['f'][0]['orig'] == 'CI TEST'
else:
    assert status['desired_state'] == 'idle'
    assert poll()['f'] == []
if sys.argv[1] == 'message':
    ctrl('PUT', '/message', {'epoch': status['epoch'], 'expected_revision': status['revision'],
        'operation_id': str(uuid.uuid4()), 'line1':'CI TEST', 'line2':'',
        'ttl_seconds': 60})
    assert poll()['f'][0]['orig'] == 'CI TEST'
status = ctrl('GET')
with socket.create_connection(('127.0.0.1', 18081), timeout=2) as raw:
    with ctx.wrap_socket(raw, server_hostname='127.0.0.1') as conn:
        digest = hashlib.sha256(conn.getpeercert(binary_form=True)).hexdigest()
print(status['epoch'], status['revision'], digest)
PY
}
phase=bridge-message
first_status=$(check message)
read -r first revision old_leaf <<< "$first_status"
phase=atomic-online-renewal
expected=$(sudo openssl x509 -in "$work/candidate/cert.pem" -outform DER | sha256sum | cut -d' ' -f1)
sudo python3 - "$work" "$PWD/deploy" <<'PYEXCHANGE'
import pathlib, sys
sys.path.insert(0, sys.argv[2])
import certificates
root = pathlib.Path(sys.argv[1])
certificates.exchange(root / 'bridge/tls', root / 'candidate')
PYEXCHANGE
current_status=$(check renewed)
read -r current current_revision new_leaf <<< "$current_status"
test "$first" = "$current"
test "$revision" = "$current_revision"
test "$old_leaf" != "$new_leaf"
test "$expected" = "$new_leaf"
echo 'Container parent bind mount, verified new certificate and unchanged active revision: PASS'
phase=bridge-stop
docker stop --time 20 "$name" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$name")" = 0
phase=bridge-restart
docker start "$name" >/dev/null
second_status=$(check idle)
read -r second _ _ <<< "$second_status"
test "$first" != "$second"
echo 'Container bridge TLS, unprivileged message rendering, shutdown and fresh idle epoch: PASS'

phase=kernel-ownership
docker run --rm --network none --read-only --cap-drop ALL --cap-add NET_ADMIN \
    --security-opt no-new-privileges:true --tmpfs /state:rw,nosuid,nodev,noexec,mode=0700 \
    --mount "type=bind,src=$PWD/bridge/tests/namespace/check_service.py,dst=/check.py,readonly" \
    --entrypoint python flightwall-routing:ci /check.py
