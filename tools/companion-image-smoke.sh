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
python3 - "$work" <<'PY'
import json, pathlib, sys, uuid
p = pathlib.Path(sys.argv[1])
(p / 'bridge.json').write_text(json.dumps({
    'display_id': str(uuid.uuid4()), 'label': 'CI synthetic',
    'device_source': '127.0.0.1', 'device_bind': '127.0.0.1', 'device_port': 18080,
    'control_bind': '127.0.0.1', 'control_port': 18081, 'token_file': '/config/token',
    'tls_cert': '/config/cert.pem', 'tls_key': '/config/key.pem',
}))
(p / 'token').write_text('a' * 43)
PY
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/key.pem" -out "$work/cert.pem" \
    -days 1 -subj /CN=CI -addext subjectAltName=IP:127.0.0.1 >/dev/null 2>&1
sudo chown root:root "$work" "$work/bridge.json" "$work/cert.pem"
sudo chmod 755 "$work"
sudo chmod 444 "$work/bridge.json" "$work/cert.pem"
sudo chown 65532:65532 "$work/token" "$work/key.pem"
sudo chmod 600 "$work/token" "$work/key.pem"
phase=bridge-start
docker run -d --name "$name" --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true --mount "type=bind,src=$work,dst=/config,readonly" \
    flightwall-bridge:ci >/dev/null
check() {
    docker exec -i "$name" python - "$1" <<'PY'
import json, os, pathlib, ssl, sys, time, urllib.request, uuid
import msgpack
assert os.geteuid() == 65532
cfg = json.loads(pathlib.Path('/config/bridge.json').read_text())
token = pathlib.Path('/config/token').read_text()
ctx = ssl.create_default_context(cafile='/config/cert.pem')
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
assert status['desired_state'] == 'idle'
assert poll()['f'] == []
if sys.argv[1] == 'message':
    ctrl('PUT', '/message', {'epoch': status['epoch'], 'expected_revision': status['revision'],
        'operation_id': str(uuid.uuid4()), 'line1':'CI TEST', 'line2':'',
        'ttl_seconds': 60})
    assert poll()['f'][0]['orig'] == 'CI TEST'
print(status['epoch'])
PY
}
phase=bridge-message
first=$(check message)
phase=bridge-stop
docker stop --time 20 "$name" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$name")" = 0
phase=bridge-restart
docker start "$name" >/dev/null
second=$(check idle)
test "$first" != "$second"
echo 'Container bridge TLS, unprivileged message rendering, shutdown and fresh idle epoch: PASS'

phase=kernel-ownership
docker run --rm --network none --read-only --cap-drop ALL --cap-add NET_ADMIN \
    --security-opt no-new-privileges:true --tmpfs /state:rw,nosuid,nodev,noexec,mode=0700 \
    --mount "type=bind,src=$PWD/bridge/tests/namespace/check_service.py,dst=/check.py,readonly" \
    --entrypoint python flightwall-routing:ci /check.py
