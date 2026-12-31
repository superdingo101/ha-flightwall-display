#!/usr/bin/env python3
"""Owner-run, bounded physical acceptance on an explicitly enrolled lab gateway."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import fcntl
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import statistics
import subprocess
import sys
import tempfile
import time
from uuid import uuid4
from types import SimpleNamespace

OLD = ""
MOUNT = Path("/")
DEVICE = ""
LISTENER = ""
CONTROL = ""
INTERFACE = ""
DURATION = 300
SOAK_DURATION = 1500
SOAK_ABORT_SECONDS = 1400
SOAK_MIN_SECONDS = 900
SOAK_NATIVE_SECONDS = 55
SOAK_CLEAR_TTL = 75
SOAK_EXPIRY_TTL = 65
SOAK_HOLD = 10
SOAK_SEQUENCE = ("CLEAR", "REPLACE", "EXPIRE") * 3
CLEAR_TTL = 60
CLEAR_DELIVERY_WAIT = 45
CLEAR_VISIBLE_HOLD = 10
EXPIRY_TTL = 45
EXPIRY_DELIVERY_WAIT = 40
NATIVE_CHECK_SECONDS = 35
MULTI_RECOVERY_SECONDS = 45
API_HOST = 'api.theflightwall.com'
DISCOVERY_SECONDS = 55
RECOVERY_CAPTURE_SECONDS = 150
POST_CLEANUP_SECONDS = 55
COUNTER_NAMES = {"native_to_api", "native_from_api", "local_input"}
NFT = "/usr/sbin/nft"

def say(msg):
    print(msg, flush=True)

def cmd(*args, timeout=20, check=True, data=None):
    return subprocess.run(args, input=data, text=True, capture_output=True,
                          timeout=timeout, check=check)

class PreflightError(ValueError):
    pass

def require(condition, message):
    if not condition:
        raise PreflightError(message)

def owner_write(path, content):
    with path.open("x") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(content)

def tables():
    raw = json.loads(cmd(NFT, "-j", "list", "tables").stdout)
    return {entry["table"]["name"] for entry in raw["nftables"] if "table" in entry}

def load_scope(root):
    s = json.loads((root / "scope.json").read_text())
    require(re.fullmatch(r"[0-9a-f]{16}", s["id"]) is not None, "invalid scope")
    ident = s["id"]
    return s, "flightwall-on-demand-" + ident, "flightwall_lab_" + ident

def cleanup(root):
    _, unit, table = load_scope(root)
    # The service stop hook and independent timer can race. Serialize them.
    fd = os.open(root / "cleanup.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if table in tables():
            cmd(NFT, "delete", "table", "ip", table)
        # Only the randomly named test container, never the original one.
        listed = cmd("docker", "ps", "-a", "--format", "{{.Names}}").stdout.splitlines()
        if unit in listed:
            cmd("docker", "rm", "-f", unit)
        require(table not in tables(), "test routing table still present")
        require(unit not in cmd("docker", "ps", "-a", "--format", "{{.Names}}").stdout.splitlines(),
                "temporary bridge still present")
        say("Cleanup verification: PASS; normal routing restored for new connections")
    finally:
        os.close(fd)

def stop_and_cleanup(root, unit):
    cmd("systemctl", "stop", unit, check=False, timeout=25)
    state = cmd("systemctl", "show", "-p", "ActiveState", "--value", unit,
                check=False).stdout.strip()
    require(state in ("inactive", "failed"), "controller stop not verified; rollback retained")
    cleanup(root)


def public_targets(values):
    addresses = tuple(sorted(set(str(ipaddress.IPv4Address(v)) for v in values)))
    require(1 <= len(addresses) <= 8 and
            all(ipaddress.IPv4Address(v).is_global and not ipaddress.IPv4Address(v).is_multicast
                for v in addresses), "expected one to eight public unicast API addresses")
    return addresses


def target_tuple(target):
    return (target,) if isinstance(target, str) else tuple(target)


def observer_batch(table, config):
    """Diagnostic counters only, in the same disposable rule table."""
    addresses = public_targets(config.destinations)
    target = addresses[0] if len(addresses) == 1 else "{ " + ", ".join(addresses) + " }"
    return (
        f"add counter ip {table} native_to_api\n"
        f"add counter ip {table} native_from_api\n"
        f"add counter ip {table} local_input\n"
        f"add chain ip {table} observe_forward {{ type filter hook forward priority 100; policy accept; }}\n"
        f'add rule ip {table} observe_forward iifname "{config.interface}" '
        f"ip saddr {config.device} ip daddr {target} tcp dport 80 counter name native_to_api\n"
        f'add rule ip {table} observe_forward oifname "{config.interface}" '
        f"ip saddr {target} ip daddr {config.device} tcp sport 80 counter name native_from_api\n"
        f"add chain ip {table} observe_input {{ type filter hook input priority -1; policy accept; }}\n"
        f'add rule ip {table} observe_input iifname "{config.interface}" '
        f"ip saddr {config.device} ip daddr {config.listener} tcp dport {config.device_port} "
        "ct status dnat counter name local_input\n"
    )


def observations(table):
    raw = json.loads(cmd(NFT, "-j", "list", "table", "ip", table, timeout=3).stdout)
    counters = {}
    active = None
    for entry in raw["nftables"]:
        counter = entry.get("counter", {})
        if counter.get("name") in COUNTER_NAMES:
            counters[counter["name"]] = counter["packets"]
        aset = entry.get("set", {})
        if aset.get("name") == "active_targets":
            active = bool(aset.get("elem", []))
    require(active is not None and counters.keys() == COUNTER_NAMES
            and all(type(v) is int and v >= 0 for v in counters.values()),
            "diagnostic counters are not ready")
    return active, counters

def diagnostic_config(config, scope):
    """Keep the observation scope separate from the controller's dynamic targets."""
    if config.api_hostname is None:
        return config
    require(scope.get("observe") is True, "hostname test requires diagnostics")
    return replace(config, destinations=public_targets(scope["observer_targets"]))


def hostname_lookup(hostname, baseline, resolver):
    addresses = resolver(hostname)
    # The controller still validates the result and its freshness independently.
    same = set(addresses) == set(baseline)
    say(f"Controller API lookup: {len(addresses)} public addresses; initial scope "
        + ("matches" if same else "changed"))
    return addresses


HOSTNAME_LOOKUP_LOG = re.compile(
    r"Controller API lookup: [1-8] public addresses; initial scope (matches|changed)"
)


def hostname_log_evidence(lines):
    active = False
    lookups = active_lookups = 0
    unstable = False
    for line in lines:
        if line == "Local message diversion active":
            active = True
        elif line in ("Normal flight routing restored for new connections",
                      "Temporary route table removed"):
            active = False
        match = HOSTNAME_LOOKUP_LOG.fullmatch(line)
        if match:
            lookups += 1
            active_lookups += int(active)
            unstable |= match.group(1) == "changed"
        if line == "API hostname scope unavailable; normal routing":
            unstable = True
    return lookups, active_lookups, unstable


def route_duration(scope):
    # Only the explicit root-owned finite soak mode extends the lab lifetime.
    # No caller-controlled arbitrary duration and no change to retry/lease TTL.
    soak = scope.get("soak", False)
    require(type(soak) is bool, "invalid soak mode")
    require(not soak or (scope.get("observe") is True and "observer_targets" in scope),
            "soak requires scoped hostname observation")
    return SOAK_DURATION if soak else DURATION


def route(root):
    # Import only staged, root-owned reviewed source.
    sys.path.insert(0, str(root / "bridge"))
    from routing import lease
    s, _, table = load_scope(root)
    config = lease.Settings.load(str(root / "route.json"))
    duration = route_duration(s)
    require(not s.get("soak") or config.api_hostname == API_HOST,
            "soak requires the authorized hostname")
    lease.verify_ingress(config)
    diagnostic = diagnostic_config(config, s)
    stop = False
    def handle(*_):
        nonlocal stop
        stop = True
    signal.signal(signal.SIGTERM, handle)
    signal.signal(signal.SIGINT, handle)
    fd = os.open(lease.LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077,
                "unsafe controller lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with lease.gateway_guard():
            require(not any(t.startswith("flightwall_lab_") for t in tables()),
                        "another FlightWall routing table already exists")
            class ObservedLease(lease.NftLease):
                def start(self):
                    super().start()
                    try:
                        self.apply(observer_batch(self.table, diagnostic))
                    except BaseException:
                        self.close()
                        raise

            r = (ObservedLease if s.get("observe") is True else lease.NftLease)(config)
            r.table = table
            if config.api_hostname is not None:
                say("Runtime hostname mode enabled")
                lease.run(config, duration, route=r, stopped=lambda: stop,
                          resolve=lambda hostname: hostname_lookup(
                              hostname, diagnostic.destinations, lease.resolve_targets))
            else:
                lease.run(config, duration, route=r, stopped=lambda: stop)
    finally:
        os.close(fd)

def mounted_path(value):
    p = Path(value)
    require(p.is_absolute() and p.is_relative_to("/lab"), "unexpected bridge file location")
    local = MOUNT / p.relative_to("/lab")
    require(local.resolve().is_relative_to(MOUNT.resolve()) and local.is_file()
            and not local.is_symlink(), "invalid existing enrollment file")
    return local

def find_config():
    found = []
    for path in MOUNT.glob("*.json"):
        if path.is_symlink() or path.stat().st_size > 8192:
            continue
        try:
            cfg = json.loads(path.read_text())
        except (ValueError, OSError):
            continue
        if isinstance(cfg, dict) and {"display_id", "token_file", "control_bind",
            "device_bind", "device_source", "control_port", "device_port",
            "tls_cert", "tls_key"} <= cfg.keys():
            found.append((path, cfg))
    require(len(found) == 1, "could not uniquely locate existing HTTPS bridge configuration")
    p, c = found[0]
    require((c["device_source"], c["device_bind"], c["control_bind"]) ==
            (DEVICE, LISTENER, CONTROL), "existing enrollment network no longer matches the specified gateway")
    require(all(type(c[k]) is int and 1024 <= c[k] <= 65535
                for k in ("device_port", "control_port")), "invalid listener port")
    return p, c

def discover_target():
    # Match only the POST request line at the TCP payload start. Print no
    # payloads or raw addresses, and do not save a capture file.
    offset = "((tcp[12] & 0xf0) >> 2)"
    prefix = b"POST /v2/flights "
    checks = [f"tcp[{offset}+{i}:4] = 0x{prefix[i:i+4].hex()}" for i in (0,4,8,12)]
    checks.append(f"tcp[{offset}+16:1] = 0x{prefix[16]:02x}")
    filt = f"ip and src host {DEVICE} and tcp dst port 80 and " + " and ".join(checks)
    say("Watching for two ordinary FlightWall polls (up to 40 seconds)...")
    try:
        result = cmd("tcpdump", "-nn", "-q", "-l", "-i", INTERFACE, "-s", "128",
                     "-c", "2", filt, timeout=40)
    except subprocess.TimeoutExpired:
        raise PreflightError("could not establish the current flight API destination") from None
    ips = re.findall(r"> ((?:\d{1,3}\.){3}\d{1,3})\.80:", result.stdout)
    require(len(ips) == 2 and ips[0] == ips[1], "flight API destination was not stable")
    addr = ipaddress.IPv4Address(ips[0])
    require(addr.is_global and not addr.is_multicast, "destination is not public unicast")
    say("Exact device/API destination scope: PASS")
    return str(addr)


def resolve_api_ipv4():
    # Use ordinary system resolution of the previously observed vendor
    # hostname, not a new DNS service or an HTTP request to the vendor.
    result = cmd("getent", "ahostsv4", API_HOST, timeout=8, check=False)
    require(result.returncode == 0, "vendor hostname resolution failed")
    rows = [line.split() for line in result.stdout.splitlines() if line.strip()]
    require(rows and all(len(row) >= 2 and row[1] in ("STREAM", "DGRAM", "RAW")
                         for row in rows), "unexpected resolver output")
    return public_targets(row[0] for row in rows)


def discover_targets():
    begin = resolve_api_ipv4()
    say(f"Vendor hostname: {API_HOST}")
    say(f"Currently resolved public IPv4 candidates: {len(begin)}")
    filters = passive_filters(DEVICE)
    selected = {k: filters[k] for k in ("posts", "syn", "response_data", "http_2xx",
                                        "http_3xx", "http_4xx", "http_5xx")}
    verify_passive_filters(selected)
    say(f"Watching ordinary device flight polls for {DISCOVERY_SECONDS}s...")
    captures = capture_window(selected, DISCOVERY_SECONDS)
    posts = [p for p in captures["posts"] if p[1] == DEVICE and p[4] == 80]
    # Require two distinct connections rather than duplicate/retransmitted
    # packets, and native response payload as well as the exact POST marker.
    observed = {p[3] for p in posts}
    flows = {(p[3], p[2]) for p in posts}
    syn_flows = {(p[3], p[2]) for p in captures["syn"] if p[1] == DEVICE and p[4] == 80}
    end = resolve_api_ipv4()
    say(f"Observed flight POST packets: {len(posts)}")
    say(f"Distinct observed flight destinations: {len(observed)}")
    say(f"Distinct observed client connections: {len(flows)}")
    say(f"Observed flight connection tuples with SYN: {len(flows & syn_flows)}")
    require(all(len(packets) < 500 for packets in captures.values()),
            "discovery capture reached its limit")
    require(begin == end, "API addresses changed during discovery; no route enabled")
    require(len(flows & syn_flows) >= 2 and observed <= set(begin),
            "observed flight polls do not establish the resolved hostname scope; no route enabled")
    evidence = correlate_native(captures, DEVICE, begin)
    require(evidence["response_data"] > 0,
            "no correlated native response payload; no route enabled")
    say(f"Exact device/API hostname scope: PASS ({len(begin)} public addresses)")
    say("All observed flight destinations are within this scope; no raw addresses printed.")
    return begin


def check_resolved_scope(target):
    # A test is deliberately finite and does not dynamically widen its
    # allowlist. If DNS changes, stop rather than diverting stale/new targets.
    require(tuple(target_tuple(target)) == resolve_api_ipv4(),
            "API address scope changed; no further messages will be sent")
    say("Current API hostname scope revalidated: PASS")

def bridge_request(c, ca, token, method="GET", body=None):
    ctx = ssl.create_default_context(cafile=str(ca))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = http.client.HTTPSConnection(CONTROL, c["control_port"], context=ctx, timeout=2)
    headers = {"Authorization": "Bearer " + token, "Connection": "close"}
    path = "/v1/displays/" + c["display_id"]
    if method != "GET":
        path += "/message"
        headers["Content-Type"] = "application/json"
    try:
        conn.request(method, path, headers=headers, body=None if body is None else json.dumps(body))
        res = conn.getresponse()
        require(res.status == 200, "authenticated bridge action not available")
        data = res.read(8193)
        require(len(data) <= 8192, "unexpected bridge response size")
        value = json.loads(data)
        require(type(value) is dict, "invalid bridge response")
        if method == "GET":
            require(value.get("id") == c["display_id"], "unexpected enrolled bridge")
        return value
    finally:
        conn.close()


def verify_status(c, ca, token):
    value = bridge_request(c, ca, token)
    require(value.get("desired_state") == "idle", "unexpected initial bridge state")


def mutate(c, ca, token, status, method, **fields):
    body = {"epoch": status["epoch"], "expected_revision": status["revision"],
            "operation_id": str(uuid4()), **fields}
    receipt = bridge_request(c, ca, token, method, body)
    require(receipt.get("epoch") == status["epoch"] and
            receipt.get("revision") == status["revision"] + 1,
            "unexpected bridge action revision")
    return receipt


def counter_delta(before, after):
    result = {k: after[k] - before[k] for k in COUNTER_NAMES}
    require(all(v >= 0 for v in result.values()), "diagnostic counter unexpectedly reset")
    return result


def wait_served(c, ca, token, receipt, table, before, timeout):
    started = time.monotonic()
    deadline = started + timeout
    next_progress = 10
    try:
        while time.monotonic() < deadline:
            status = bridge_request(c, ca, token)
            require(status.get("epoch") == receipt["epoch"] and
                    status.get("revision") == receipt["revision"] and
                    status.get("desired_state") == "message",
                    "message replaced or expired before delivery")
            if status.get("last_served_revision") == receipt["revision"]:
                say(f"Local message served to physical device: PASS ({time.monotonic()-started:.1f}s)")
                return
            elapsed = time.monotonic() - started
            if elapsed >= next_progress:
                say(f"Waiting for next device poll: {int(elapsed)}s / {timeout}s")
                next_progress += 10
            time.sleep(1)
        raise PreflightError("message delivery to the physical device was not observed")
    finally:
        # Evidence remains useful even if a poll never reaches the bridge.
        # No conntrack flushes, forced disconnects or vendor request replay.
        try:
            active, after = observations(table)
            delta = counter_delta(before, after)
            say("Delivery-window temporary lease active: " + ("YES" if active else "NO"))
            say(f"Delivery-window redirected INPUT packets: {delta['local_input']}")
            say(f"Delivery-window native outbound packets: {delta['native_to_api']}")
            say(f"Delivery-window native inbound packets: {delta['native_from_api']}")
        except (PreflightError, OSError, subprocess.SubprocessError, ValueError):
            say("Delivery-window counter diagnostics unavailable.")


def idle_status(c, ca, token, expected):
    status = bridge_request(c, ca, token)
    require(status.get("desired_state") == "idle" and
            status.get("epoch") == expected["epoch"] and
            status.get("revision") == expected["revision"],
            "expected idle state was not preserved")
    return status


def correlate_native(captures, device, target):
    # Match response metadata to an observed outbound flight POST on the same
    # IPv4 connection tuple, in timestamp order. This does not interpret bodies.
    targets = set(target_tuple(target))
    requests = [p for p in captures["posts"]
                if p[1] == device and p[3] in targets and p[4] == 80]
    earliest = {}
    for p in requests:
        key = (p[3], p[2])
        earliest[key] = min(p[0], earliest.get(key, p[0]))
    def count_incoming(name):
        return sum(p[1] in targets and p[2] == 80 and p[3] == device
                   and (p[1], p[4]) in earliest and p[0] >= earliest[p[1], p[4]]
                   for p in captures[name])
    return {"posts": len(requests), "response_data": count_incoming("response_data"),
            **{f"http_{digit}xx": count_incoming(f"http_{digit}xx") for digit in "2345"}}


def distinct_success_flows(captures, device, target):
    """Count matched successful connection tuples, not packet markers."""
    targets = set(target_tuple(target))
    earliest = {}
    for ts, src, sport, dst, dport in captures["posts"]:
        if src == device and dst in targets and dport == 80:
            key = (dst, sport)
            earliest[key] = min(ts, earliest.get(key, ts))
    return len({(src, dport) for ts, src, sport, dst, dport in captures["http_2xx"]
                if src in targets and sport == 80 and dst == device
                and (src, dport) in earliest and ts >= earliest[src, dport]})


def observe_native(c, ca, token, table, target, name, expected, seconds=NATIVE_CHECK_SECONDS,
                   min_success_flows=0):
    say(f"=== {name}: CHECKING NORMAL FLIGHT TRAFFIC ({seconds}s) ===")
    # Five-second lease plus margin, allowing the last local connection to end.
    time.sleep(7)
    start = idle_status(c, ca, token, expected)
    active, before = observations(table)
    require(not active, "temporary diversion is still active during idle")
    filters = passive_filters(DEVICE)
    filters = {k: v for k, v in filters.items() if k in
               ("posts", "response_data", "http_2xx", "http_3xx", "http_4xx", "http_5xx")}
    captures = capture_window(filters, seconds)
    evidence = correlate_native(captures, DEVICE, target)
    # Detect a hostname-scope change even when a subset of known addresses
    # continues working. Never silently widen the diversion.
    observed = {p[3] for p in captures["posts"] if p[1] == DEVICE and p[4] == 80}
    outside = observed - set(target_tuple(target))
    say(f"Distinct observed flight destinations inside scope: {len(observed - outside)}")
    say(f"Distinct observed flight destinations outside scope: {len(outside)}")
    if not isinstance(target, str):
        for index, address in enumerate(target_tuple(target), 1):
            per_address = correlate_native(captures, DEVICE, address)
            say(f"  Scoped API {index}: POSTs={per_address['posts']}, "
                f"HTTP 2xx={per_address['http_2xx']}, 5xx={per_address['http_5xx']}")
    active, after = observations(table)
    finish = idle_status(c, ca, token, expected)
    deltas = counter_delta(before, after)
    local_unchanged = finish.get("last_served_revision") == start.get("last_served_revision")
    say(f"Native device-to-API packets: {deltas['native_to_api']}")
    say(f"Native API-to-device packets: {deltas['native_from_api']}")
    say(f"Observed flight POST packets: {evidence['posts']}")
    say(f"Matched incoming TCP payload packets: {evidence['response_data']}")
    say("Matched HTTP classes 2xx/3xx/4xx/5xx: " +
        "/".join(str(evidence[f"http_{digit}xx"]) for digit in "2345"))
    say(f"Redirected INPUT packets in idle window: {deltas['local_input']}")
    say("Local bridge delivery unchanged: " + ("YES" if local_unchanged else "NO"))
    bounded = all(len(packets) < 500 for packets in captures.values())
    routing_pass = (bounded and not active and deltas["native_to_api"] > 0
                    and deltas["native_from_api"] > 0 and deltas["local_input"] == 0
                    and evidence["posts"] > 0 and evidence["response_data"] > 0
                    and local_unchanged)
    say(f"{name} ROUTING: " + ("PASS" if routing_pass else "INCONCLUSIVE"))
    http_success = routing_pass and evidence["http_2xx"] > 0
    if min_success_flows:
        flows = distinct_success_flows(captures, DEVICE, target)
        say(f"Distinct matched HTTP 2xx connection tuples: {flows}")
        http_success = (http_success and flows >= min_success_flows
                        and not evidence["http_4xx"] and not evidence["http_5xx"])
    if evidence["http_4xx"] or evidence["http_5xx"]:
        say(f"{name} HTTP: upstream error-status packet observed")
    say(f"{name} HTTP SUCCESS: " + ("PASS" if http_success else "INCONCLUSIVE"))
    if not isinstance(target, str):
        require(not outside, "flight destination outside verified scope; no further messages")
    return routing_pass, http_success


def automatic_test(c, ca, token, table, target, recovery_seconds=NATIVE_CHECK_SECONDS):
    say("=== AUTOMATIC SHORT TEST; DO NOT RUN THE HA SCRIPT ===")
    say("Watch the display. This test sends two labeled synthetic messages.")
    status = bridge_request(c, ca, token)
    results = [observe_native(c, ca, token, table, target, "BASELINE", status)]
    require(results[0][0], "native baseline not established; no message sent")
    status = idle_status(c, ca, token, status)
    if not isinstance(target, str):
        check_resolved_scope(target)
    say(f"=== CLEAR TEST MESSAGE (up to {CLEAR_DELIVERY_WAIT}s to catch a poll; clear {CLEAR_VISIBLE_HOLD}s after delivery) ===")
    _, before = observations(table)
    receipt = mutate(c, ca, token, status, "PUT", line1="CLEAR TEST",
                     line2="AUTO RESTORE", ttl_seconds=CLEAR_TTL)
    wait_served(c, ca, token, receipt, table, before, CLEAR_DELIVERY_WAIT)
    time.sleep(CLEAR_VISIBLE_HOLD)
    status = bridge_request(c, ca, token)
    require(status.get("desired_state") == "message" and
            status.get("epoch") == receipt["epoch"] and
            status.get("revision") == receipt["revision"],
            "clear-test message already expired or changed")
    cleared = mutate(c, ca, token, status, "DELETE")
    results.append(observe_native(c, ca, token, table, target, "AFTER EXPLICIT CLEAR", cleared, seconds=recovery_seconds))
    require(results[-1][0], "native recovery not established; expiry test deferred")
    status = idle_status(c, ca, token, cleared)
    if not isinstance(target, str):
        check_resolved_scope(target)
    say(f"=== EXPIRY TEST MESSAGE ({EXPIRY_TTL}-second total lifetime) ===")
    _, before = observations(table)
    deadline = time.monotonic() + EXPIRY_TTL + 5
    receipt = mutate(c, ca, token, status, "PUT", line1="EXPIRY TEST",
                     line2="AUTO RESTORE", ttl_seconds=EXPIRY_TTL)
    wait_served(c, ca, token, receipt, table, before, EXPIRY_DELIVERY_WAIT)
    while time.monotonic() < deadline:
        status = bridge_request(c, ca, token)
        require(status.get("epoch") == receipt["epoch"], "unexpected bridge restart")
        if status.get("desired_state") == "idle":
            require(status["revision"] == receipt["revision"] + 1, "unexpected expiry revision")
            break
        require(status.get("revision") == receipt["revision"], "expiry-test message replaced")
        time.sleep(1)
    else:
        raise PreflightError("automatic message expiry not observed")
    results.append(observe_native(c, ca, token, table, target, "AFTER AUTOMATIC EXPIRY", status, seconds=recovery_seconds))
    say("=== NATIVE ROUTING EVIDENCE ===")
    say("All three idle windows, native routing: " +
        ("PASS" if all(routing for routing, _ in results) else "INCONCLUSIVE"))
    say("All three idle windows, HTTP success: " +
        ("PASS" if all(http for _, http in results) else "INCONCLUSIVE"))
    say("HTTP success does not establish that any nearby aircraft were in the response.")


def recovery_filters(device):
    """Only packet summaries for the enrolled device, including other web endpoints."""
    filters = passive_filters(device)
    web80 = f"ip and host {device} and tcp port 80"
    filters.update({
        "tcp80": web80,
        "tcp443": f"ip and host {device} and tcp port 443",
        "fin": f"{web80} and (tcp[13] & 0x01) != 0",
        "rst": f"{web80} and (tcp[13] & 0x04) != 0",
    })
    return filters


def recovery_phase(captures, device, target, begin, end, name):
    """Report no addresses, merely counts, with explicit phase boundaries."""
    window = {k: [p for p in v if begin <= p[0] < end] for k, v in captures.items()}
    outbound = [p for p in window["tcp80"] if p[1] == device and p[4] == 80]
    inbound = [p for p in window["tcp80"] if p[3] == device and p[2] == 80]
    posts = [p for p in window["posts"] if p[1] == device and p[4] == 80]
    evidence = correlate_native(window, device, target)
    targets = set(target_tuple(target))
    other = [p for p in posts if p[3] not in targets]
    say(f"=== {name} ===")
    say(f"Observation window: {end-begin:.1f}s")
    say(f"All outbound TCP80 packets: {len(outbound)}")
    say(f"All incoming TCP80 packets: {len(inbound)}")
    say(f"Outbound TCP80 packets to enrolled API target: {sum(p[3] in targets for p in outbound)}")
    say(f"Outbound TCP80 packets to other destinations: {sum(p[3] not in targets for p in outbound)}")
    say(f"New TCP80 connection SYN packets: {len(window['syn'])}")
    say(f"Flight POST packets to enrolled API target: {evidence['posts']}")
    say(f"Flight POST packets to other destinations: {len(other)}")
    say(f"Distinct other flight POST destinations: {len({p[3] for p in other})}")
    say(f"TCP80 FIN packets: {len(window['fin'])}")
    say(f"TCP80 RST packets: {len(window['rst'])}")
    say(f"TCP443 packets, both directions: {len(window['tcp443'])}")
    say(f"Matched API response payload packets: {evidence['response_data']}")
    say("Matched API HTTP classes 2xx/3xx/4xx/5xx: " +
        "/".join(str(evidence[f"http_{digit}xx"]) for digit in "2345"))
    # A local NAT reply appears as the public API on the device-facing wire;
    # only the separate idle forwarding counters can prove native routing.
    return evidence


def recovery_test(c, ca, token, table, target):
    say("=== SINGLE MESSAGE RECOVERY TEST; DO NOT RUN THE HA SCRIPT ===")
    status = bridge_request(c, ca, token)
    native, _ = observe_native(c, ca, token, table, target, "BASELINE", status)
    require(native, "native baseline not established; no message sent")
    status = idle_status(c, ca, token, status)
    filters = recovery_filters(DEVICE)
    say(f"Continuous metadata-only observation for {RECOVERY_CAPTURE_SECONDS}s")
    say("Only one message will be sent. Watch for RECOVERY TEST.")
    pool = ThreadPoolExecutor(max_workers=1)
    started = time.time()
    start_mono = time.monotonic()
    capture = pool.submit(capture_window, filters, RECOVERY_CAPTURE_SECONDS)
    try:
        # Start capture processes before the message can change routing.
        time.sleep(2)
        before_time = time.time()
        _, before = observations(table)
        receipt = mutate(c, ca, token, status, "PUT", line1="RECOVERY TEST",
                         line2="AUTO RESTORE", ttl_seconds=CLEAR_TTL)
        wait_served(c, ca, token, receipt, table, before, CLEAR_DELIVERY_WAIT)
        delivered = time.time()
        time.sleep(CLEAR_VISIBLE_HOLD)
        current = bridge_request(c, ca, token)
        require(current.get("desired_state") == "message" and
                current.get("epoch") == receipt["epoch"] and
                current.get("revision") == receipt["revision"],
                "message already expired or changed")
        clear_started = time.time()
        cleared = mutate(c, ca, token, current, "DELETE")
        say("Explicit clear accepted. No second message will be sent.")
        time.sleep(7)
        idle_begin = time.time()
        active, idle_before = observations(table)
        require(not active, "temporary diversion is still active after clear")
        idle = idle_status(c, ca, token, cleared)
        say("Temporary diversion inactive: PASS")
        # Keep observing without sending messages or resetting connections.
        # The bounded capture began before message delivery.
        while not capture.done():
            remaining = max(0, int(RECOVERY_CAPTURE_SECONDS - (time.monotonic()-start_mono)))
            say(f"Observing recovery; approximately {remaining}s left")
            try:
                capture.result(timeout=10)
            except TimeoutError:
                continue
        captures = capture.result()
        ended = time.time()
        active, idle_after = observations(table)
        finish = idle_status(c, ca, token, cleared)
        phases = [
            (started, before_time, "BEFORE MESSAGE"),
            (before_time, delivered, "DELIVERY"),
            (delivered, clear_started, "AFTER DELIVERY, BEFORE CLEAR"),
            (clear_started, idle_begin, "FIRST 7 SECONDS AFTER CLEAR"),
            (idle_begin, ended, "IDLE RECOVERY"),
        ]
        evidence = {}
        for begin, end, name in phases:
            evidence = recovery_phase(captures, DEVICE, target, begin, end, name)
        deltas = counter_delta(idle_before, idle_after)
        say(f"Idle native outbound packets: {deltas['native_to_api']}")
        say(f"Idle native inbound packets: {deltas['native_from_api']}")
        say(f"Idle redirected INPUT packets: {deltas['local_input']}")
        unchanged = idle.get("last_served_revision") == finish.get("last_served_revision")
        say("Idle local delivery unchanged: " + ("YES" if unchanged else "NO"))
        bounded = all(len(packets) < 500 for packets in captures.values())
        passed = (bounded and not active and unchanged and deltas["local_input"] == 0
                  and deltas["native_to_api"] > 0 and deltas["native_from_api"] > 0
                  and evidence["posts"] > 0 and evidence["response_data"] > 0)
        say("IDLE RECOVERY ROUTING: " + ("PASS" if passed else "INCONCLUSIVE"))
        say("IDLE RECOVERY HTTP SUCCESS: " +
            ("PASS" if passed and evidence["http_2xx"] else "INCONCLUSIVE"))
        say("Expiry test deferred until recovery is understood.")
    finally:
        # Never wait for observer threads before the outer finally restores
        # routing. The observers themselves are bounded and read-only.
        pool.shutdown(wait=False, cancel_futures=True)


BRIDGE_CRASH_TTL = 180
BRIDGE_CRASH_RECOVERY_SECONDS = 55


def controller_pid(unit):
    require(cmd("systemctl", "is-active", unit, check=False).returncode == 0,
            "controller not active; crash recovery cannot be established")
    pid = cmd("systemctl", "show", "-p", "MainPID", "--value", unit).stdout.strip()
    require(pid.isdecimal() and int(pid) > 0, "controller PID unavailable")
    return pid


def bridge_process_state(unit):
    # Inspect only non-secret process metadata, never the container environment.
    fields = cmd("docker", "inspect", "--format",
                 "{{.Id}} {{.State.Running}} {{.State.ExitCode}} {{.RestartCount}}",
                 unit).stdout.split()
    require(len(fields) == 4 and re.fullmatch(r"[0-9a-f]{64}", fields[0])
            and fields[1] in ("true", "false") and fields[2].isdecimal()
            and fields[3].isdecimal(), "temporary bridge process metadata unavailable")
    return tuple(fields)


def crash_guard(unit, pid, container_id):
    require(controller_pid(unit) == pid, "controller stopped or restarted during crash recovery")
    require(bridge_process_state(unit) == (container_id, "false", "137", "0"),
            "temporary bridge did not remain SIGKILL-stopped")


def bridge_crash_test(c, ca, token, table, target, unit):
    say("=== BRIDGE CRASH RECOVERY; DO NOT RUN THE HA SCRIPT ===")
    status = bridge_request(c, ca, token)
    require(all(observe_native(c, ca, token, table, target, "BASELINE", status)),
            "healthy native baseline not established; no message sent")
    status = idle_status(c, ca, token, status)
    check_resolved_scope(target)
    require(re.fullmatch(r"flightwall-on-demand-[0-9a-f]{16}", unit)
            and unit != OLD and table == "flightwall_lab_" + unit.rsplit("-", 1)[1],
            "unexpected temporary crash-test scope")
    pid = controller_pid(unit)
    container_id, running, exit_code, restarts = bridge_process_state(unit)
    require((running, exit_code, restarts) == ("true", "0", "0"),
            "temporary bridge is not freshly running")
    active, before = observations(table)
    require(not active, "unexpected diversion before crash-test message")
    started = time.monotonic()
    receipt = mutate(c, ca, token, status, "PUT", line1="BRIDGE CRASH TEST",
                     line2="AUTO RESTORE", ttl_seconds=BRIDGE_CRASH_TTL)
    wait_served(c, ca, token, receipt, table, before, CLEAR_DELIVERY_WAIT)
    current = bridge_request(c, ca, token)
    require(current.get("desired_state") == "message"
            and current.get("epoch") == receipt["epoch"]
            and current.get("revision") == receipt["revision"],
            "crash-test message no longer active")
    require(controller_pid(unit) == pid
            and bridge_process_state(unit) == (container_id, "true", "0", "0"),
            "temporary processes changed before crash")
    active, after = observations(table)
    require(active and counter_delta(before, after)["local_input"] > 0,
            "active device diversion not established; no crash induced")
    require(time.monotonic() - started < 60, "crash-test preparation exceeded deadline")
    say("Active message and temporary diversion verified: PASS")
    # Kill only the immutable ID of the newly started, no-restart lab bridge.
    # Leave the controller, diagnostic table and independent rollback running.
    cmd("docker", "kill", "--signal=KILL", container_id, timeout=15)
    say("Temporary bridge SIGKILL issued; no clear or expiry requested.")
    crash_guard(unit, pid, container_id)
    time.sleep(7)
    crash_guard(unit, pid, container_id)
    active, before = observations(table)
    require(not active, "diversion still active after crash grace period")
    say("Diversion inactive after crash grace period: PASS")
    say(f"=== NATIVE RECOVERY WITH BRIDGE STOPPED ({BRIDGE_CRASH_RECOVERY_SECONDS}s) ===")
    begin = time.time()
    captures = capture_window(recovery_filters(DEVICE), BRIDGE_CRASH_RECOVERY_SECONDS)
    end = time.time()
    crash_guard(unit, pid, container_id)
    active, after = observations(table)
    evidence = recovery_phase(captures, DEVICE, target, begin, end, "AFTER BRIDGE CRASH")
    delta = counter_delta(before, after)
    outside = {p[3] for p in captures["posts"] if p[1] == DEVICE and p[4] == 80} - set(target_tuple(target))
    say(f"Distinct flight POST destinations outside scope: {len(outside)}")
    say(f"Native outbound packets: {delta['native_to_api']}")
    say(f"Native inbound packets: {delta['native_from_api']}")
    say(f"Redirected INPUT packets: {delta['local_input']}")
    say("Same controller PID and killed bridge verified: PASS")
    require(time.monotonic() - started < BRIDGE_CRASH_TTL,
            "recovery observation exceeded original message lifetime")
    check_resolved_scope(target)
    passed = (not outside and not active and all(len(p) < 500 for p in captures.values())
              and delta["local_input"] == 0 and delta["native_to_api"] > 0
              and delta["native_from_api"] > 0 and evidence["posts"] > 0
              and evidence["response_data"] > 0)
    say("BRIDGE CRASH NATIVE ROUTING: " + ("PASS" if passed else "INCONCLUSIVE"))
    say("BRIDGE CRASH HTTP SUCCESS: " +
        ("PASS" if passed and evidence["http_2xx"] else "INCONCLUSIVE"))
    require(passed and evidence["http_2xx"], "native recovery after bridge crash not established")
    say("Recovery verified before controller cleanup and before original message expiry.")


CONTROLLER_CRASH_PROPERTIES = (
    "ActiveState", "SubState", "MainPID", "ControlPID", "ExecMainPID",
    "ExecMainStartTimestampMonotonic", "ExecMainCode", "ExecMainStatus",
    "Result", "Restart", "NRestarts", "KillMode", "ExecStop", "ExecStopPost",
)
CONTROLLER_STOP_HOOKS = ("ExecStop", "ExecStopPost")


def controller_crash_state(unit):
    args = [arg for key in CONTROLLER_CRASH_PROPERTIES for arg in ("-p", key)]
    lines = cmd("systemctl", "show", "--all", *args, unit, timeout=3).stdout.splitlines()
    pairs = [line.split("=", 1) for line in lines if "=" in line]
    values = dict(pairs)
    missing = set(CONTROLLER_CRASH_PROPERTIES) - values.keys()
    require(len(pairs) == len(values)
            and values.keys() <= set(CONTROLLER_CRASH_PROPERTIES)
            and missing <= set(CONTROLLER_STOP_HOOKS),
            "controller process metadata unavailable")
    if missing:
        # Debian 12 systemd 252 omits empty ExecStop/ExecStopPost arrays
        # even with show --all. Absence alone is not evidence of no hook.
        # Read the typed properties of the exact disposable service; only
        # a successful, explicitly empty D-Bus array establishes no hook.
        require(re.fullmatch(r"flightwall-(?:on-demand|crash-rehearsal)-[0-9a-f]{16}", unit)
                is not None, "unexpected controller metadata scope")
        path = "/org/freedesktop/systemd1/unit/" + unit.replace("-", "_2d") + "_2eservice"
        for key in CONTROLLER_STOP_HOOKS:
            if key not in missing:
                continue
            result = cmd("busctl", "get-property", "org.freedesktop.systemd1", path,
                         "org.freedesktop.systemd1.Service", key, timeout=3, check=False)
            require(result.returncode == 0 and result.stdout.strip() == "a(sasbttttuii) 0",
                    "controller empty stop-hook metadata not verified: " + key)
            values[key] = ""
    return values


def controller_crash_policy(state):
    return (state["Restart"] == "no" and state["NRestarts"] == "0"
            and state["KillMode"] == "control-group"
            and not state["ExecStop"] and not state["ExecStopPost"])


def controller_crash_alive(state):
    return (controller_crash_policy(state) and state["ActiveState"] == "active"
            and state["SubState"] == "running" and state["ControlPID"] == "0"
            and state["MainPID"].isdecimal() and int(state["MainPID"]) > 0
            and state["MainPID"] == state["ExecMainPID"]
            and state["ExecMainStartTimestampMonotonic"].isdecimal()
            and int(state["ExecMainStartTimestampMonotonic"]) > 0)


def controller_crash_killed(state, initial):
    # systemd records CLD_KILLED (2) with signal status SIGKILL (9).
    return (controller_crash_policy(state)
            and state["ActiveState"] == "failed" and state["SubState"] == "failed"
            and state["Result"] == "signal"
            and state["MainPID"] == state["ControlPID"] == "0"
            and state["ExecMainCode"] == "2" and state["ExecMainStatus"] == "9"
            and state["ExecMainPID"] == initial["ExecMainPID"]
            and state["ExecMainStartTimestampMonotonic"] ==
                initial["ExecMainStartTimestampMonotonic"])


def wait_controller_killed(unit, initial):
    deadline = time.monotonic() + 3
    while True:
        state = controller_crash_state(unit)
        if controller_crash_killed(state, initial):
            return
        require(time.monotonic() < deadline, "controller SIGKILL not verified")
        time.sleep(0.1)


def rehearse_controller_crash(ident):
    # Prove the actual gateway systemd behavior on an inert, time-limited
    # service before any bridge is started or routing table is created.
    require(re.fullmatch(r"[0-9a-f]{16}", ident), "invalid rehearsal scope")
    unit = "flightwall-crash-rehearsal-" + ident
    cmd("systemd-run", "--unit", unit, "--property", "Type=exec",
        "--property", "RuntimeMaxSec=20s", "--property", "Restart=no",
        "--property", "KillMode=control-group", "/usr/bin/sleep", "20")
    try:
        initial = controller_crash_state(unit)
        require(controller_crash_alive(initial), "inert controller rehearsal not active")
        cmd("systemctl", "kill", "--kill-whom=all", "--signal=SIGKILL", unit, timeout=3)
        wait_controller_killed(unit, initial)
    finally:
        cmd("systemctl", "stop", unit, check=False, timeout=10)
        state = cmd("systemctl", "show", "-p", "ActiveState", "--value", unit,
                    check=False).stdout.strip()
        require(state in ("inactive", "failed"), "inert rehearsal stop not verified")
        cmd("systemctl", "reset-failed", unit, check=False, timeout=3)
    say("Inert systemd SIGKILL and no-cleanup-hook rehearsal: PASS")


def rollback_timer_guard(unit):
    require(cmd("systemctl", "is-active", unit + "-rollback.timer",
                check=False, timeout=3).returncode == 0,
            "independent rollback timer not active")


def controller_crash_bridge_guard(c, ca, token, unit, container_id, receipt):
    require(bridge_process_state(unit) == (container_id, "true", "0", "0"),
            "temporary bridge stopped or restarted")
    status = bridge_request(c, ca, token)
    require(status.get("desired_state") == "message"
            and status.get("epoch") == receipt["epoch"]
            and status.get("revision") == receipt["revision"]
            and status.get("last_served_revision") == receipt["revision"]
            and status.get("remaining_seconds", 0) > 0,
            "original message no longer active on live bridge")


def controller_crash_test(c, ca, token, table, target, unit):
    say("=== CONTROLLER CRASH RECOVERY; DO NOT RUN THE HA SCRIPT ===")
    require(re.fullmatch(r"flightwall-on-demand-[0-9a-f]{16}", unit)
            and unit != OLD and table == "flightwall_lab_" + unit.rsplit("-", 1)[1],
            "unexpected temporary controller scope")
    rollback_timer_guard(unit)
    initial = controller_crash_state(unit)
    require(controller_crash_alive(initial),
            "controller must be running without restart or stop hooks")
    container_id, running, exit_code, restarts = bridge_process_state(unit)
    require((running, exit_code, restarts) == ("true", "0", "0"),
            "temporary bridge is not freshly running")
    status = bridge_request(c, ca, token)
    require(all(observe_native(c, ca, token, table, target, "BASELINE", status)),
            "healthy native baseline not established; no message sent")
    status = idle_status(c, ca, token, status)
    check_resolved_scope(target)
    active, before = observations(table)
    require(not active, "unexpected diversion before crash-test message")
    started = time.monotonic()
    receipt = mutate(c, ca, token, status, "PUT", line1="CONTROLLER CRASH",
                     line2="AUTO RESTORE", ttl_seconds=BRIDGE_CRASH_TTL)
    wait_served(c, ca, token, receipt, table, before, CLEAR_DELIVERY_WAIT)
    controller_crash_bridge_guard(c, ca, token, unit, container_id, receipt)
    rollback_timer_guard(unit)
    current = controller_crash_state(unit)
    require(controller_crash_alive(current)
            and current["ExecMainPID"] == initial["ExecMainPID"]
            and current["ExecMainStartTimestampMonotonic"] ==
                initial["ExecMainStartTimestampMonotonic"],
            "temporary controller changed before crash")
    active, after = observations(table)
    require(active and counter_delta(before, after)["local_input"] > 0,
            "active device diversion not established; no crash induced")
    require(time.monotonic() - started < 60, "crash-test preparation exceeded deadline")
    say("Active message, temporary diversion and independent rollback verified: PASS")
    # Only the exact randomized test service and its own children. No
    # ExecStop/ExecStopPost or restart on this one service; the rollback
    # timer and the launcher finally block remain independent of it.
    cmd("systemctl", "kill", "--kill-whom=all", "--signal=SIGKILL", unit, timeout=3)
    say("Temporary controller SIGKILL issued; bridge left running.")
    # Demand evidence of the real kernel lease after process death, not merely
    # that a pre-crash lease existed. If it expires too quickly to observe,
    # this run is inconclusive and the normal cleanup still executes.
    wait_controller_killed(unit, initial)
    active, _ = observations(table)
    require(active, "live kernel lease after controller death not observed")
    say("Controller killed; routing table and active kernel lease still present: PASS")
    time.sleep(7)
    require(controller_crash_killed(controller_crash_state(unit), initial),
            "controller did not remain dead")
    rollback_timer_guard(unit)
    active, before = observations(table)
    require(not active, "kernel diversion still active after crash grace period")
    controller_crash_bridge_guard(c, ca, token, unit, container_id, receipt)
    say("Kernel lease expired with controller dead, table intact and message active: PASS")
    say(f"=== NATIVE RECOVERY WITH CONTROLLER DEAD ({BRIDGE_CRASH_RECOVERY_SECONDS}s) ===")
    begin = time.time()
    captures = capture_window(recovery_filters(DEVICE), BRIDGE_CRASH_RECOVERY_SECONDS)
    end = time.time()
    require(controller_crash_killed(controller_crash_state(unit), initial),
            "controller did not remain dead during native recovery")
    rollback_timer_guard(unit)
    active, after = observations(table)
    controller_crash_bridge_guard(c, ca, token, unit, container_id, receipt)
    evidence = recovery_phase(captures, DEVICE, target, begin, end, "AFTER CONTROLLER CRASH")
    delta = counter_delta(before, after)
    outside = {p[3] for p in captures["posts"] if p[1] == DEVICE and p[4] == 80} - set(target_tuple(target))
    say(f"Distinct flight POST destinations outside scope: {len(outside)}")
    say(f"Native outbound packets: {delta['native_to_api']}")
    say(f"Native inbound packets: {delta['native_from_api']}")
    say(f"Redirected INPUT packets: {delta['local_input']}")
    say("Controller dead, same live bridge and unchanged active message: PASS")
    check_resolved_scope(target)
    require(time.monotonic() - started < BRIDGE_CRASH_TTL,
            "recovery observation exceeded original message lifetime")
    passed = (not outside and not active and all(len(p) < 500 for p in captures.values())
              and delta["local_input"] == 0 and delta["native_to_api"] > 0
              and delta["native_from_api"] > 0 and evidence["posts"] > 0
              and evidence["response_data"] > 0)
    say("CONTROLLER CRASH NATIVE ROUTING: " + ("PASS" if passed else "INCONCLUSIVE"))
    say("CONTROLLER CRASH HTTP SUCCESS: " +
        ("PASS" if passed and evidence["http_2xx"] else "INCONCLUSIVE"))
    require(passed and evidence["http_2xx"], "native recovery after controller crash not established")
    say("Kernel fail-open recovery verified before cleanup and original message expiry.")


HA_RESTART_TTL = 180
HA_RESTART_START_WAIT = 65
HA_RESTART_CLEAR_WAIT = 125


def ha_restart_active(status, original, elapsed):
    """Same in-memory message, with its original monotonic expiration."""
    remaining = status.get("remaining_seconds")
    require(status.get("epoch") == original["epoch"]
            and status.get("revision") == original["revision"]
            and status.get("desired_state") == "message"
            and type(remaining) in (int, float) and math.isfinite(remaining)
            and remaining > 0
            and abs(remaining - (original["remaining_seconds"] - elapsed)) <= 3,
            "bridge message replaced, expired or original deadline changed")


def ha_restart_test(c, ca, token, table, target, unit):
    """Backup-side observer; only the enrolled disposable HA sends actions."""
    say("=== HA RESTART RECOVERY; BASELINE FIRST ===")
    rollback_timer_guard(unit)
    pid = controller_pid(unit)
    container = bridge_process_state(unit)
    require(container[1:] == ("true", "0", "0"), "temporary bridge not freshly running")
    initial = bridge_request(c, ca, token)
    require(all(observe_native(c, ca, token, table, target, "BASELINE", initial)),
            "healthy native baseline not established")
    idle_status(c, ca, token, initial)
    check_resolved_scope(target)
    active, before = observations(table)
    require(not active, "unexpected diversion before HA action")
    say("=== RUN HA RESTART HELPER ON HOMEASSISTANT NOW ===")
    deadline = time.monotonic() + HA_RESTART_START_WAIT
    while True:
        status = bridge_request(c, ca, token)
        require(status.get("epoch") == initial["epoch"], "bridge epoch changed")
        if status.get("desired_state") == "message":
            seen = time.monotonic()
            break
        require(status.get("desired_state") == "idle" and status.get("revision") == initial["revision"],
                "unexpected HA action before restart message")
        require(time.monotonic() < deadline, "HA restart helper did not send a message in time")
        time.sleep(1)
    require(status.get("revision") == initial["revision"] + 1
            and type(status.get("remaining_seconds")) in (int, float)
            and HA_RESTART_TTL - 15 <= status["remaining_seconds"] <= HA_RESTART_TTL,
            "unexpected HA restart message revision or lifetime")
    original = status
    wait_served(c, ca, token, original, table, before, CLEAR_DELIVERY_WAIT)
    active, served = observations(table)
    require(active and counter_delta(before, served)["local_input"] > 0,
            "active physical diversion not established")
    say("HA-originated message served; observing unchanged bridge state through HA restart.")
    while True:
        rollback_timer_guard(unit)
        require(controller_pid(unit) == pid and bridge_process_state(unit) == container,
                "bridge or controller changed during HA restart window")
        status = bridge_request(c, ca, token)
        elapsed = time.monotonic() - seen
        require(elapsed < HA_RESTART_CLEAR_WAIT and elapsed + 5 < original["remaining_seconds"],
                "HA clear not observed before original expiry and acceptance deadline")
        if status.get("desired_state") == "idle":
            require(status.get("epoch") == original["epoch"]
                    and status.get("revision") == original["revision"] + 1
                    and status.get("remaining_seconds") == 0,
                    "unexpected idle state after HA restart")
            break
        ha_restart_active(status, original, elapsed)
        require(status.get("last_served_revision") == original["revision"],
                "original message delivery evidence changed")
        active, _ = observations(table)
        if not active:
            # HA may clear between the status and kernel observations. Re-read
            # before treating a disappearing diversion as a failure.
            latest = bridge_request(c, ca, token)
            require(latest.get("desired_state") == "idle",
                    "diversion did not remain active while message was active")
            continue
        time.sleep(2)
    say("Bridge retained original revision and deadline until HA clear: PASS")
    check_resolved_scope(target)
    require(all(observe_native(c, ca, token, table, target, "AFTER HA CLEAR", status)),
            "native recovery after HA clear not established")
    require(controller_pid(unit) == pid and bridge_process_state(unit) == container,
            "bridge or controller changed before recovery completed")
    say("HA RESTART BRIDGE AND NATIVE RECOVERY: PASS")
    say("Combine with HA-side process restart and action evidence; no visual claim.")


CONTROL_OUTAGE_SECONDS = 75
CONTROL_OUTAGE_OBSERVATION = 35
CONTROL_OUTAGE_TTL = 220


def control_outage_batch(table, address, port, seconds=CONTROL_OUTAGE_SECONDS):
    """Drop only LOCAL output to the temporary control listener, with kernel expiry."""
    require(re.fullmatch(r"flightwall_lab_[0-9a-f]{16}", table)
            and str(ipaddress.IPv4Address(address)) == address
            and ipaddress.IPv4Address(address).is_private
            and not ipaddress.IPv4Address(address).is_multicast
            and type(port) is int and 1024 <= port <= 65535
            and type(seconds) is int and 1 <= seconds <= CONTROL_OUTAGE_SECONDS,
            "invalid temporary control outage scope")
    return (
        f"add set ip {table} fault_ports {{ type inet_service; flags timeout; }}\n"
        f"add counter ip {table} fault_drops\n"
        f"add chain ip {table} fault_output {{ type filter hook output priority 0; policy accept; }}\n"
        f'add rule ip {table} fault_output oifname "lo" ip daddr {address} '
        f"tcp dport @fault_ports counter name fault_drops drop\n"
        f"add element ip {table} fault_ports {{ {port} timeout {seconds}s }}\n"
    )


def control_outage_state(table):
    raw = json.loads(cmd(NFT, "-j", "list", "table", "ip", table, timeout=3).stdout)
    enabled = None
    drops = None
    for entry in raw["nftables"]:
        aset = entry.get("set", {})
        if aset.get("name") == "fault_ports":
            enabled = bool(aset.get("elem", []))
        counter = entry.get("counter", {})
        if counter.get("name") == "fault_drops":
            drops = counter.get("packets")
    require(enabled is not None and type(drops) is int and drops >= 0,
            "temporary control outage evidence unavailable")
    return enabled, drops


def verify_local_control_route(address):
    routes = json.loads(cmd("ip", "-j", "-4", "route", "get", address).stdout)
    require(len(routes) == 1 and routes[0].get("type") == "local"
            and routes[0].get("dev") == "lo"
            and routes[0].get("dst") == address,
            "control endpoint is not a local loopback route")


def require_control_timeout(c, ca, token, table):
    before_enabled, before_drops = control_outage_state(table)
    require(before_enabled, "control outage not active")
    try:
        bridge_request(c, ca, token)
    except TimeoutError:
        pass
    else:
        raise PreflightError("control endpoint did not time out")
    enabled, drops = control_outage_state(table)
    require(enabled and drops > before_drops,
            "control timeout was not corroborated by scoped packet drops")


def control_outage_test(c, ca, token, table, target, unit):
    say("=== SCOPED CONTROL CONNECTION OUTAGE; DO NOT RUN THE HA SCRIPT ===")
    require(re.fullmatch(r"flightwall-on-demand-[0-9a-f]{16}", unit)
            and unit != OLD and table == "flightwall_lab_" + unit.rsplit("-", 1)[1],
            "unexpected temporary control outage scope")
    rollback_timer_guard(unit)
    verify_local_control_route(CONTROL)
    pid = controller_pid(unit)
    container = bridge_process_state(unit)
    require(container[1:] == ("true", "0", "0"), "temporary bridge not freshly running")

    def guard():
        rollback_timer_guard(unit)
        require(controller_pid(unit) == pid and bridge_process_state(unit) == container,
                "bridge or controller changed during control outage")

    initial = bridge_request(c, ca, token)
    require(all(observe_native(c, ca, token, table, target, "BASELINE", initial)),
            "healthy native baseline not established")
    initial = idle_status(c, ca, token, initial)
    check_resolved_scope(target)
    active, before = observations(table)
    require(not active, "unexpected diversion before control outage test")
    receipt = mutate(c, ca, token, initial, "PUT", line1="CONTROL OUTAGE TEST",
                     line2="AUTO RECOVERY", ttl_seconds=CONTROL_OUTAGE_TTL)
    wait_served(c, ca, token, receipt, table, before, CLEAR_DELIVERY_WAIT)
    original = bridge_request(c, ca, token)
    seen = time.monotonic()
    require(original.get("last_served_revision") == receipt["revision"]
            and original.get("revision") == receipt["revision"]
            and original.get("epoch") == receipt["epoch"]
            and original.get("desired_state") == "message"
            and 165 <= original.get("remaining_seconds", 0) <= CONTROL_OUTAGE_TTL,
            "original active message not established or insufficient lifetime")
    active, current = observations(table)
    require(active and counter_delta(before, current)["local_input"] > 0,
            "active physical diversion not established")
    guard()
    verify_local_control_route(CONTROL)
    started = time.monotonic()
    cmd(NFT, "-f", "-", timeout=3, data=control_outage_batch(table, CONTROL, c["control_port"]))
    require_control_timeout(c, ca, token, table)
    say("Temporary local control timeout, exact scoped drop counter: PASS")
    # Do not clear or renew the outage. The kernel removes the port element
    # automatically, including if the launcher/controller dies.
    time.sleep(7)
    guard()
    require_control_timeout(c, ca, token, table)
    active, before = observations(table)
    require(not active, "diversion still active during control timeout")
    say("Native route restored while control connection unavailable: PASS")
    begin = time.time()
    captures = capture_window(recovery_filters(DEVICE), CONTROL_OUTAGE_OBSERVATION)
    end = time.time()
    guard()
    require_control_timeout(c, ca, token, table)
    active, after = observations(table)
    delta = counter_delta(before, after)
    evidence = recovery_phase(captures, DEVICE, target, begin, end, "CONTROL CONNECTION UNAVAILABLE")
    outside = {p[3] for p in captures["posts"] if p[1] == DEVICE and p[4] == 80} - set(target_tuple(target))
    say(f"Distinct flight POST destinations outside scope: {len(outside)}")
    say(f"Native outbound packets: {delta['native_to_api']}")
    say(f"Native inbound packets: {delta['native_from_api']}")
    say(f"Redirected INPUT packets: {delta['local_input']}")
    require(not outside and not active and all(len(p) < 500 for p in captures.values())
            and delta["local_input"] == 0 and delta["native_to_api"] > 0
            and delta["native_from_api"] > 0 and evidence["posts"] > 0
            and evidence["response_data"] > 0 and evidence["http_2xx"] > 0,
            "native recovery during control outage not established")
    say("CONTROL OUTAGE NATIVE ROUTING AND HTTP SUCCESS: PASS")
    say("Waiting for automatic expiration of the scoped control fault...")
    deadline = started + CONTROL_OUTAGE_SECONDS + 8
    while True:
        guard()
        require(time.monotonic() < deadline, "control outage element did not expire")
        enabled, _ = control_outage_state(table)
        if not enabled:
            require(time.monotonic() - started >= CONTROL_OUTAGE_SECONDS - 1,
                    "control outage disappeared before kernel expiration")
            break
        time.sleep(1)
    restored = time.monotonic()
    say("Kernel control fault expired automatically; same controller and bridge: PASS")
    # Actual bridge contact must be newer than the end of the fault, not just
    # the old last_served_revision (which intentionally stays unchanged).
    deadline = restored + CLEAR_DELIVERY_WAIT
    while True:
        guard()
        require(time.monotonic() < deadline, "message redelivery after control recovery not observed")
        status = bridge_request(c, ca, token)
        now = time.monotonic()
        ha_restart_active(status, original, now - seen)
        require(status.get("last_served_revision") == original["revision"],
                "original delivery revision not preserved")
        active, counters = observations(table)
        age = status.get("contact_age_seconds")
        if (active and counters["local_input"] > after["local_input"]
                and type(age) in (int, float) and math.isfinite(age)
                and 0 <= age < now - restored):
            break
        time.sleep(1)
    require(not control_outage_state(table)[0], "control fault unexpectedly active again")
    say("Original message redelivered after control recovery; same revision and original deadline: PASS")
    check_resolved_scope(target)
    cleared = mutate(c, ca, token, status, "DELETE")
    require(all(observe_native(c, ca, token, table, target, "AFTER CONTROL RECOVERY CLEAR", cleared)),
            "native recovery after clear not established")
    guard()
    say("CONTROL CONNECTION OUTAGE RECOVERY: PASS")



def soak_scope_health(unit, *, final=False):
    result = cmd("journalctl", "-u", unit, "--no-pager", "-o", "cat", timeout=5)
    lookups, active_lookups, unstable = hostname_log_evidence(result.stdout.splitlines())
    require(lookups >= 1 and not unstable, "controller hostname scope changed or unavailable")
    if final:
        require(lookups >= 2 and active_lookups >= 1,
                "runtime hostname refresh during diversion not established")


def soak_active_status(status, receipt, sent, acknowledged, ttl, now):
    remaining = status.get("remaining_seconds")
    require(status.get("epoch") == receipt["epoch"]
            and status.get("revision") == receipt["revision"]
            and status.get("desired_state") == "message"
            and status.get("last_served_revision") == receipt["revision"]
            and type(remaining) in (int, float) and math.isfinite(remaining)
            and 0 < remaining <= ttl
            and ttl - (now - sent) - 3 <= remaining <= ttl - (now - acknowledged) + 3,
            "soak message revision, delivery or original deadline changed")


def soak_test(c, ca, token, table, target, unit):
    say("=== EXTENDED RELIABILITY SOAK; DO NOT RUN THE HA SCRIPT ===")
    say(f"Planned cycles: {len(SOAK_SEQUENCE)}; minimum active test runtime: {SOAK_MIN_SECONDS // 60} minutes.")
    require(re.fullmatch(r"flightwall-on-demand-[0-9a-f]{16}", unit)
            and unit != OLD and table == "flightwall_lab_" + unit.rsplit("-", 1)[1],
            "unexpected temporary soak scope")
    started = time.monotonic()
    pid = controller_pid(unit)
    container = bridge_process_state(unit)
    require(container[1:] == ("true", "0", "0"), "temporary bridge not freshly running")

    def guard():
        require(time.monotonic() - started < SOAK_ABORT_SECONDS, "soak runtime budget exceeded")
        rollback_timer_guard(unit)
        require(controller_pid(unit) == pid and bridge_process_state(unit) == container,
                "temporary bridge or controller changed during soak")

    def scope_guard():
        guard()
        check_resolved_scope(target)
        soak_scope_health(unit)

    def native(name, expected):
        require(all(observe_native(c, ca, token, table, target, name, expected,
                                   seconds=SOAK_NATIVE_SECONDS, min_success_flows=2)),
                "soak native routing or HTTP success not established")
        scope_guard()
        idle = idle_status(c, ca, token, expected)
        require(idle.get("remaining_seconds") == 0, "idle state retains a message deadline")
        return idle

    def send(status, line, ttl):
        # Recheck hostname scope and the exact prior revision before every
        # mutation, including a replacement. No unknown-outcome retry.
        scope_guard()
        active, before = observations(table)
        require(active == (status["desired_state"] == "message"),
                "unexpected diversion before soak message")
        sent = time.monotonic()
        receipt = mutate(c, ca, token, status, "PUT", line1=line,
                         line2="LOCAL SOAK", ttl_seconds=ttl)
        acknowledged = time.monotonic()
        wait_served(c, ca, token, receipt, table, before, CLEAR_DELIVERY_WAIT)
        guard()
        actual = bridge_request(c, ca, token)
        soak_active_status(actual, receipt, sent, acknowledged, ttl, time.monotonic())
        active, after = observations(table)
        require(active and counter_delta(before, after)["local_input"] > 0,
                "soak physical diversion not established")
        return receipt, sent, acknowledged, ttl

    def active_after_hold(message):
        time.sleep(SOAK_HOLD)
        guard()
        status = bridge_request(c, ca, token)
        soak_active_status(status, *message, time.monotonic())
        active, _ = observations(table)
        require(active, "soak active diversion disappeared before hold completed")
        return status

    def wait_expiry(message):
        receipt, sent, acknowledged, ttl = message
        while True:
            guard()
            now = time.monotonic()
            require(now < acknowledged + ttl + 8, "soak expiry deadline missed")
            status = bridge_request(c, ca, token)
            now = time.monotonic()
            if status.get("desired_state") == "idle":
                require(status.get("epoch") == receipt["epoch"]
                        and status.get("revision") == receipt["revision"] + 1
                        and status.get("last_served_revision") == receipt["revision"]
                        and status.get("remaining_seconds") == 0
                        and sent + ttl - 2 <= now <= acknowledged + ttl + 8,
                        "unexpected or mistimed soak expiry")
                return status
            soak_active_status(status, *message, now)
            if status["remaining_seconds"] > 7:
                active, _ = observations(table)
                require(active, "soak diversion disappeared before expiry")
            time.sleep(1)

    guard()
    initial = bridge_request(c, ca, token)
    require(initial.get("desired_state") == "idle" and initial.get("remaining_seconds") == 0,
            "temporary bridge not initially idle")
    idle = native("SOAK BASELINE", initial)
    counts = {"CLEAR": 0, "REPLACE": 0, "EXPIRE": 0}
    for index, mode in enumerate(SOAK_SEQUENCE, 1):
        require(time.monotonic() - started < SOAK_ABORT_SECONDS - 200,
                "insufficient finite runtime for another soak cycle")
        say(f"=== SOAK CYCLE {index}/{len(SOAK_SEQUENCE)}: {mode} ===")
        ttl = SOAK_EXPIRY_TTL if mode == "EXPIRE" else SOAK_CLEAR_TTL
        msg = send(idle, f"SOAK {index:02d} {mode}", ttl)
        if mode == "EXPIRE":
            expected = wait_expiry(msg)
            say("Original message expired at expected deadline: PASS")
        else:
            status = active_after_hold(msg)
            if mode == "REPLACE":
                msg = send(status, f"SOAK {index:02d} UPDATED", SOAK_CLEAR_TTL)
                status = active_after_hold(msg)
                say("Fresh replacement revision served and held: PASS")
            scope_guard()
            status = bridge_request(c, ca, token)
            soak_active_status(status, *msg, time.monotonic())
            expected = mutate(c, ca, token, status, "DELETE")
        idle = native(f"SOAK CYCLE {index} IDLE", expected)
        counts[mode] += 1
        say(f"Soak cycle {index}: PASS; elapsed {time.monotonic() - started:.0f}s")
    while time.monotonic() - started < SOAK_MIN_SECONDS:
        guard()
        idle = native("SOAK EXTENDED IDLE", idle)
    guard()
    soak_scope_health(unit, final=True)
    require(idle["epoch"] == initial["epoch"]
            and idle["revision"] == initial["revision"] + 2 * len(SOAK_SEQUENCE) + counts["REPLACE"],
            "unexpected final soak revision")
    say(f"Completed clear/replacement/expiry cycles: {counts['CLEAR']}/{counts['REPLACE']}/{counts['EXPIRE']}")
    say(f"Final same-process observation duration: {time.monotonic() - started:.1f}s")
    say("EXTENDED RELIABILITY SOAK: PASS")



def post_cleanup_recovery(target, *, strict=False):
    say(f"=== READ-ONLY OBSERVATION AFTER VERIFIED CLEANUP ({POST_CLEANUP_SECONDS}s) ===")
    require(not any(t.startswith("flightwall_lab_") for t in tables()),
            "unexpected routing table after cleanup")
    begin = time.time()
    captures = capture_window(recovery_filters(DEVICE), POST_CLEANUP_SECONDS)
    end = time.time()
    evidence = recovery_phase(captures, DEVICE, target, begin, end, "POST-CLEANUP")
    bounded = all(len(packets) < 500 for packets in captures.values())
    routing = bounded and evidence["posts"] > 0 and evidence["response_data"] > 0
    success = bounded and evidence["http_2xx"] > 0
    if strict:
        window = {k: [p for p in v if begin <= p[0] < end] for k, v in captures.items()}
        outside = {p[3] for p in window["posts"] if p[1] == DEVICE and p[4] == 80} - set(target_tuple(target))
        flows = distinct_success_flows(window, DEVICE, target)
        say(f"Post-cleanup distinct matched HTTP 2xx connection tuples: {flows}")
        routing = routing and not outside
        success = (routing and success and flows >= 2
                   and not evidence["http_4xx"] and not evidence["http_5xx"])
        require(not any(t.startswith("flightwall_lab_") for t in tables()),
                "unexpected routing table during post-cleanup observation")
        check_resolved_scope(target)
    say("POST-CLEANUP API EXCHANGE: " + ("PASS" if routing else "INCONCLUSIVE"))
    say("POST-CLEANUP HTTP SUCCESS: " + ("PASS" if success else "INCONCLUSIVE"))
    say("No network changes during post-cleanup observation.")
    if strict:
        require(routing and success, "strict soak post-cleanup exchange or HTTP success not established")


PASSIVE_SECONDS = 55


def passive_filters(device):
    """Only inspect fixed protocol markers in the kernel; emit packet metadata."""
    offset = "((tcp[12] & 0xf0) >> 2)"
    prefix = b"POST /v2/flights "
    post = " and ".join(
        [f"tcp[{offset}+{i}:4] = 0x{prefix[i:i+4].hex()}" for i in (0, 4, 8, 12)]
        + [f"tcp[{offset}+16:1] = 0x{prefix[16]:02x}"]
    )
    outbound = f"ip and src host {device} and tcp dst port 80"
    inbound = f"ip and dst host {device} and tcp src port 80"
    response = (f"{inbound} and tcp[{offset}:4] = 0x48545450 and "
                f"tcp[{offset}+8:1] = 0x20")
    return {
        "posts": f"{outbound} and {post}",
        "syn": f"{outbound} and (tcp[13] & 0x12) = 0x02",
        "response_data": (
            f"{inbound} and ip[2:2] > (((ip[0] & 0x0f) << 2) + {offset})"
        ),
        "http": response,
        **{f"http_{digit}xx": f"{response} and tcp[{offset}+9:1] = 0x{ord(digit):02x}"
           for digit in "2345"},
    }


def parse_packet_metadata(output):
    # tcpdump -tt -nn -q: time IP a.b.c.d.port > w.x.y.z.port: tcp length
    # Never emit endpoint addresses, ports, sequence numbers or packet output.
    if isinstance(output, bytes):
        output = output.decode("ascii", errors="replace")
    regex = re.compile(
        r"^(\d+\.\d+)\s+IP\s+((?:\d{1,3}\.){3}\d{1,3})\.(\d+)"
        r"\s+>\s+((?:\d{1,3}\.){3}\d{1,3})\.(\d+):", re.MULTILINE)
    return [(float(ts), src, int(sport), dst, int(dport))
            for ts, src, sport, dst, dport in regex.findall(output)]


def passive_capture(item, seconds=PASSIVE_SECONDS):
    name, filt = item
    limit = 500
    try:
        result = cmd("tcpdump", "-p", "-nn", "-q", "-tt", "-l", "-i", INTERFACE,
                     "-s", "128", "-c", str(limit), filt, timeout=seconds,
                     check=False)
        require(result.returncode == 0, f"passive capture failed: {name}")
        output = result.stdout
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or b""
    packets = parse_packet_metadata(output)
    if len(packets) >= limit:
        say(f"Capture reached packet limit: {name} (counts are lower bounds)")
    return name, packets


def capture_window(filters, seconds):
    with ThreadPoolExecutor(max_workers=len(filters)) as pool:
        return dict(pool.map(lambda item: passive_capture(item, seconds), filters.items()))


def passive_summary(captures, device):
    posts = [p for p in captures["posts"] if p[1] == device and p[4] == 80
             and ipaddress.IPv4Address(p[3]).is_global
             and not ipaddress.IPv4Address(p[3]).is_multicast]
    endpoints = sorted({p[3] for p in posts})
    say("=== PASSIVE POLL AND CONNECTION SUMMARY ===")
    say(f"Matching flight POST packets: {len(posts)}")
    say(f"Distinct public destinations for matching POSTs: {len(endpoints)}")
    for i, endpoint in enumerate(endpoints, 1):
        req = sorted(p for p in posts if p[3] == endpoint)
        ports = {p[2] for p in req}
        syn = [p for p in captures["syn"]
               if p[1] == device and p[3] == endpoint and p[2] in ports]
        same_flow_pairs = 0
        for port in ports:
            times = [p[0] for p in req if p[2] == port]
            starts = [p[0] for p in syn if p[2] == port]
            same_flow_pairs += sum(b - a >= 1 and not any(a < t <= b for t in starts)
                                   for a, b in zip(times, times[1:]))
        intervals = [b[0] - a[0] for a, b in zip(req, req[1:]) if b[0] > a[0]]
        def incoming(key):
            return sum(p[1] == endpoint and p[2] == 80 and p[3] == device and p[4] in ports
                       for p in captures[key])
        say(f"Endpoint {i} (address withheld):")
        say(f"  POST packets: {len(req)}")
        say(f"  Distinct client TCP ports: {len(ports)}")
        say(f"  New connection SYN packets on those ports: {len(syn)}")
        say(f"  Repeated POST pairs on same port without intervening SYN: {same_flow_pairs}")
        if intervals:
            say("  POST intervals min/median/max (seconds): "
                f"{min(intervals):.1f}/{statistics.median(intervals):.1f}/{max(intervals):.1f}")
        say(f"  Incoming TCP payload packets: {incoming('response_data')}")
        say(f"  Detectable HTTP status packets: {incoming('http')}")
        say("  HTTP classes 2xx/3xx/4xx/5xx: " +
            "/".join(str(incoming(f"http_{digit}xx")) for digit in "2345"))
    if not endpoints:
        say("No matching public flight POSTs observed; traffic state is inconclusive.")
    say("Repeated POSTs may represent connection reuse or retransmission.")
    say("Status markers split across TCP segments are not counted.")
    say("Raw packet contents, addresses, URLs and port numbers printed: NONE")


def verify_passive_filters(filters):
    for name, filt in filters.items():
        result = cmd("tcpdump", "-p", "-i", INTERFACE, "-s", "128", "-d", filt,
                     check=False, timeout=5)
        require(result.returncode == 0, f"passive filter check failed: {name}")
    say("Metadata-only capture filters: PASS")


def passive_only():
    require(not any(t.startswith("flightwall_lab_") for t in tables()), "existing test route found")
    ips = json.loads(cmd("ip", "-j", "-4", "addr", "show", "dev", INTERFACE).stdout)
    require(len(ips) == 1 and "UP" in ips[0]["flags"] and
            any(y["local"] == LISTENER for y in ips[0].get("addr_info", [])),
            "device ingress address changed")
    say("=== READ-ONLY DEVICE TRAFFIC DIAGNOSTIC ===")
    say(f"Observing only the enrolled device for {PASSIVE_SECONDS} seconds.")
    say("No bridge startup, firewall changes, HA actions or capture files.")
    filters = passive_filters(DEVICE)
    verify_passive_filters(filters)
    # Each bounded tcpdump instance prints packet summaries only; distinct BPF
    # classes avoid ever reading or displaying HTTP headers/body/token content.
    captures = capture_window(filters, PASSIVE_SECONDS)
    passive_summary(captures, DEVICE)
    say("Network configuration unchanged.")


def main():
    global OLD, MOUNT, DEVICE, LISTENER, CONTROL, INTERFACE
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", required=True, help="explicit authorized gateway hostname")
    ap.add_argument("--existing-container", required=True)
    ap.add_argument("--config-dir", required=True)
    ap.add_argument("--device", required=True)
    ap.add_argument("--listener", required=True)
    ap.add_argument("--control", required=True)
    ap.add_argument("--interface", required=True)
    modes = ap.add_mutually_exclusive_group()
    modes.add_argument("--automatic", action="store_true", help="automated clear/expiry and native traffic check")
    modes.add_argument("--multi-test", action="store_true", help="verified hostname multi-address clear/expiry test")
    modes.add_argument("--controller-crash-test", action="store_true", help="bounded crash of only the temporary lab routing controller")
    modes.add_argument("--soak-test", action="store_true", help="finite extended repeated message, replacement, expiry and idle acceptance")
    modes.add_argument("--control-outage-test", action="store_true", help="bounded temporary local control endpoint timeout and auto-recovery")
    modes.add_argument("--ha-restart-test", action="store_true", help="observe disposable HA actions and restart without changing HA on this host")
    modes.add_argument("--bridge-crash-test", action="store_true", help="bounded crash of only the temporary lab bridge")
    modes.add_argument("--hostname-test", action="store_true", help="bounded runtime hostname refresh with native traffic evidence")
    modes.add_argument("--recovery-test", action="store_true", help="single message and continuous recovery observation")
    modes.add_argument("--passive-only", action="store_true", help="read-only poll cadence and connection investigation")
    a = ap.parse_args()
    hostname_mode = a.hostname_test or a.bridge_crash_test or a.controller_crash_test or a.ha_restart_test or a.control_outage_test or a.soak_test
    a.multi_test = a.multi_test or hostname_mode
    require(socket.gethostname().split(".")[0].lower() == a.host.lower(), "wrong gateway host")
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", a.existing_container)
            is not None, "invalid container name")
    require(re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", a.interface) is not None
            and a.interface != "lo", "invalid dedicated interface")
    OLD, MOUNT, INTERFACE = a.existing_container, Path(a.config_dir).resolve(), a.interface
    private = tuple(ipaddress.IPv4Network(v) for v in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
    def scoped_ip(value):
        addr = ipaddress.IPv4Address(value)
        require(any(addr in n for n in private), "expected explicitly scoped private LAN address")
        return str(addr)
    DEVICE, LISTENER, CONTROL = map(scoped_ip, (a.device, a.listener, a.control))
    require(DEVICE not in (LISTENER, CONTROL), "device and gateway must differ")
    require(os.geteuid() == 0, "run with sudo")
    if a.passive_only:
        passive_only()
        return
    require(MOUNT.is_dir(), "existing bridge configuration not found")
    old = json.loads(cmd("docker", "inspect", OLD).stdout)[0]
    require(not old["State"]["Running"] and old["HostConfig"]["NetworkMode"] == "host",
            "original bridge must be stopped, with its original host network")
    require(any(m["Source"] == str(MOUNT) and m["Destination"] == "/lab"
                for m in old["Mounts"]), "original bridge mount has changed")
    p, c = find_config()
    token_path = mounted_path(c["token_file"])
    leaf = mounted_path(c["tls_cert"])
    mounted_path(c["tls_key"])
    st = token_path.stat()
    require(st.st_uid != 0 and not st.st_mode & 0o077 and st.st_size <= 256,
            "existing token must be private and owned by unprivileged bridge user")
    token = token_path.read_text().strip()
    require(re.fullmatch(r"[A-Za-z0-9_-]{43,128}", token) is not None, "invalid token")
    ca = None
    for candidate in sorted(MOUNT.parent.glob("**/ca*.pem")) + sorted(MOUNT.parent.glob("**/ca*.crt")):
        if not candidate.is_file() or candidate.is_symlink() or candidate.stat().st_size > 16384:
            continue
        result = cmd("openssl", "verify", "-purpose", "sslserver", "-verify_ip", CONTROL,
                     "-CAfile", str(candidate), str(leaf), check=False)
        if result.returncode == 0:
            ca = candidate
            break
    require(ca is not None, "original TLS CA missing or certificate expired; no changes made")
    require(not any(t.startswith("flightwall_lab_") for t in tables()), "existing lab route found")
    rules = cmd(NFT, "list", "ruleset").stdout
    require(not re.search(r"(?:dnat|redirect)[^\n]*(?::|to\s+)" + str(c["device_port"]) + r"\b", rules),
            "previous device diversion still exists")
    if shutil.which("iptables-save"):
        require(not re.search(r"(?:--to-destination|--to-ports)\s+\S*\b" +
                              str(c["device_port"]) + r"\b",
                              cmd("iptables-save", "-t", "nat").stdout),
                "previous iptables diversion still exists")
    ips = json.loads(cmd("ip", "-j", "-4", "addr", "show").stdout)
    require(any(x["ifname"] == INTERFACE and "UP" in x["flags"] and
                any(y["local"] == LISTENER for y in x.get("addr_info", [])) for x in ips),
            "device ingress address changed")
    require(any(any(y["local"] == CONTROL for y in x.get("addr_info", [])) for x in ips),
            "HA control address changed")
    for host, port in ((LISTENER, c["device_port"]), (CONTROL, c["control_port"])):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((host, port))
    # Probe the existing immutable image; a previous pip-at-startup container
    # may have dependencies only in its discarded writable layer.
    source = Path(__file__).resolve().parents[1] / "bridge"
    image = old["Image"]
    requirements = (source / "requirements-prototype.txt").read_text().splitlines()
    require(all(re.fullmatch(r"(aiohttp|msgpack)==[0-9.]+", r) for r in requirements)
            and len(requirements) == 2, "unexpected bridge requirements")
    probe = "import importlib.metadata as m; assert all(m.version(n)==v for n,v in " + repr(
        [r.split("==") for r in requirements]) + ")"
    result = cmd("docker", "run", "--rm", "--network", "none", "--entrypoint", "python",
                 image, "-c", probe, check=False, timeout=30)
    if result.returncode:
        say("Preparing isolated bridge image (no enrollment files in the build)...")
        # Cacheable test-only image; no data mounts or secrets during build.
        image = "flightwall-routing-lab:physical-acceptance"
        dockerfile = "FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2\nRUN python -m pip install --no-cache-dir " + " ".join(requirements) + "\n"
        with tempfile.TemporaryDirectory(prefix="flightwall-build-") as build:
            Path(build, "Dockerfile").write_text(dockerfile)
            cmd("docker", "build", "-t", image, build, timeout=600)
    target = discover_targets() if a.multi_test else discover_target()
    ident = secrets.token_hex(8)
    if a.controller_crash_test:
        rehearse_controller_crash(ident)
    if a.automatic or a.recovery_test or a.multi_test:
        table = "flightwall_lab_" + ident
        require(table not in tables(), "diagnostic table name already in use")
        config = SimpleNamespace(destinations=target_tuple(target), device=DEVICE, interface=INTERFACE,
                                 listener=LISTENER, device_port=c["device_port"])
        # Check support on the actual gateway before starting a bridge or
        # adding any rule; this invocation only validates an atomic batch.
        cmd(NFT, "-c", "-f", "-", data=f"create table ip {table}\n" +
            observer_batch(table, config))
        say("Scoped diagnostic counter rules (check only): PASS")
        if a.control_outage_test:
            verify_local_control_route(CONTROL)
            cmd(NFT, "-c", "-f", "-", data=f"create table ip {table}\n" +
                control_outage_batch(table, CONTROL, c["control_port"]))
            say("Scoped, expiring loopback control fault rule (check only): PASS")
        verify_passive_filters(recovery_filters(DEVICE) if a.recovery_test or a.multi_test else passive_filters(DEVICE))
    # Root-owned staging; original container, configuration, CA, and HA enrollment untouched.
    root = Path(tempfile.mkdtemp(prefix="flightwall-on-demand.", dir="/run"))
    unit = "flightwall-on-demand-" + ident
    scope = {"id": ident, "observe": a.automatic or a.recovery_test or a.multi_test}
    if a.soak_test:
        scope["soak"] = True
    if hostname_mode:
        scope["observer_targets"] = list(target_tuple(target))
    duration = route_duration(scope)
    owner_write(root / "scope.json", json.dumps(scope))
    script = root / "runner.py"
    shutil.copyfile(__file__, script)
    os.chmod(script, 0o600)
    shutil.copytree(source, root / "bridge", ignore=shutil.ignore_patterns("__pycache__", "tests"))
    for item in (root / "bridge").rglob("*"):
        os.chmod(item, 0o755 if item.is_dir() else 0o644)
    os.chmod(root / "bridge", 0o755)
    owner_write(root / "token", token)
    owner_write(root / "ca.pem", ca.read_text())
    os.chmod(root / "ca.pem", 0o444)
    owner_write(root / "route.json", json.dumps({
        "interface": INTERFACE, "device": DEVICE, "listener": LISTENER,
        "device_port": c["device_port"],
        **({"api_hostname": API_HOST} if hostname_mode else
           {"destinations": list(target_tuple(target))}),
        "control": CONTROL, "control_port": c["control_port"],
        "display_id": c["display_id"], "ca_file": str(root / "ca.pem"),
        "token_file": str(root / "token"),
    }))
    armed = False
    diagnostic_started = False
    try:
        say("=== ARM INDEPENDENT ROLLBACK ===")
        # Independent rollback remains armed in every mode. The normal stop
        # hook is deliberately absent only in the controller-crash experiment.
        cmd("systemd-run", "--unit", unit + "-rollback", f"--on-active={duration + 90}s",
            "/usr/bin/python3", "-I", str(script), "rollback", str(root))
        armed = True
        if a.controller_crash_test or a.ha_restart_test or a.control_outage_test or a.soak_test:
            rollback_timer_guard(unit)
        cmd("docker", "run", "-d", "--name", unit, "--network", "host",
            "--user", f"{st.st_uid}:{st.st_gid}", "--cap-drop=ALL",
            "--security-opt", "no-new-privileges", "--read-only", "--restart=no",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16m",
            "--mount", f"type=bind,source={root / 'bridge' / 'flightwall_bridge'},target=/app/flightwall_bridge,readonly",
            "--mount", f"type=bind,source={root / 'bridge' / 'flightwall_trust.py'},target=/app/flightwall_trust.py,readonly",
            "--mount", f"type=bind,source={MOUNT},target=/lab,readonly",
            "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "PYTHONPATH=/app",
            "--entrypoint", "python", image, "-m", "flightwall_bridge",
            "--config", "/lab/" + p.name, "--duration", str(duration + 60))
        for attempt in range(20):
            try:
                verify_status(c, root / "ca.pem", token)
                break
            except (OSError, ValueError, http.client.HTTPException):
                if attempt == 19:
                    raise PreflightError("bridge authenticated HTTPS readiness failed") from None
                time.sleep(1)
        say("Existing HA enrollment and authenticated HTTPS: PASS")
        stop_properties = (["--property", "Restart=no", "--property", "KillMode=control-group"]
                           if a.controller_crash_test else
                           ["--property", f"ExecStopPost=/usr/bin/python3 -I {script} cleanup {root}"])
        cmd("systemd-run", "--unit", unit, "--property", f"RuntimeMaxSec={duration + 10}s",
            "--property", "TimeoutStopSec=10s", *stop_properties,
            "/usr/bin/python3", "-I", str(script), "route", str(root))
        for _ in range(10):
            if "flightwall_lab_" + ident in tables():
                if not (a.automatic or a.recovery_test or a.multi_test):
                    break
                try:
                    observations("flightwall_lab_" + ident)
                    break
                except (PreflightError, subprocess.SubprocessError):
                    pass
            time.sleep(1)
        else:
            raise PreflightError("controller failed to arm")
        if a.controller_crash_test:
            diagnostic_started = True
            controller_crash_test(c, root / "ca.pem", token, "flightwall_lab_" + ident, target, unit)
        elif a.soak_test:
            diagnostic_started = True
            soak_test(c, root / "ca.pem", token, "flightwall_lab_" + ident, target, unit)
        elif a.control_outage_test:
            diagnostic_started = True
            control_outage_test(c, root / "ca.pem", token, "flightwall_lab_" + ident, target, unit)
        elif a.ha_restart_test:
            diagnostic_started = True
            ha_restart_test(c, root / "ca.pem", token, "flightwall_lab_" + ident, target, unit)
        elif a.bridge_crash_test:
            diagnostic_started = True
            bridge_crash_test(c, root / "ca.pem", token, "flightwall_lab_" + ident, target, unit)
        elif a.recovery_test:
            diagnostic_started = True
            recovery_test(c, root / "ca.pem", token, "flightwall_lab_" + ident, target)
        elif a.multi_test:
            diagnostic_started = True
            if hostname_mode:
                say("=== LIVE HOSTNAME MODE; DO NOT RUN THE HA SCRIPT ===")
                say("Normal-flight diagnostics retain the preflight address scope.")
                say("Actual address changes may make this finite test inconclusive.")
            automatic_test(c, root / "ca.pem", token, "flightwall_lab_" + ident, target,
                           recovery_seconds=MULTI_RECOVERY_SECONDS)
        elif a.automatic:
            automatic_test(c, root / "ca.pem", token, "flightwall_lab_" + ident, target)
        else:
            say("=== IDLE BASELINE: 20 SECONDS ===")
            say("Watch the normal flight display; the local message route is inactive.")
            time.sleep(20)
            say("=== RUN FLIGHTWALL PHYSICAL ACCEPTANCE IN TEST HA NOW ===")
            say("Watch message changes, expiry and clear. Emergency stop: Ctrl-C.")
            for elapsed in range(0, 250, 10):
                require(cmd("systemctl", "is-active", unit, check=False).returncode == 0,
                        "controller stopped early")
                say(f"Elapsed since prompt: {elapsed}s")
                time.sleep(10)
        say("=== TEST LOG ===")
    finally:
        if armed:
            # Do not cancel independent rollback before verified cleanup.
            stop_and_cleanup(root, unit)
            cmd("systemctl", "stop", unit + "-rollback.timer", check=False)
            result = cmd("journalctl", "-u", unit, "--no-pager", "-o", "cat", check=False)
            # Display only known sanitized controller status messages.
            lines = result.stdout.splitlines()
            for line in lines:
                if line in {"FlightWall on-demand routing test armed; idle route unchanged",
                            "Local message diversion active",
                            "Normal flight routing restored for new connections",
                            "Temporary route table removed"} or (hostname_mode and (
                        line in {"Runtime hostname mode enabled",
                                 "API hostname scope unavailable; normal routing"}
                        or HOSTNAME_LOOKUP_LOG.fullmatch(line)
                        or re.fullmatch(r"API hostname scope available: [1-8] public addresses", line))):
                    say(line)
            if hostname_mode:
                lookups, active_lookups, unstable = hostname_log_evidence(lines)
                say(f"Controller successful hostname lookups: {lookups}")
                say(f"Controller lookups during active diversion: {active_lookups}")
                say("Initial hostname scope stable: " + ("NO" if unstable else "YES"))
                if not (a.bridge_crash_test or a.controller_crash_test or a.ha_restart_test or a.control_outage_test or a.soak_test):
                    say("Runtime hostname refresh evidence: " +
                        ("PASS" if lookups >= 2 and active_lookups >= 1 and not unstable
                         else "INCONCLUSIVE"))
        shutil.rmtree(root)
        say("Original bridge and HA enrollment preserved.")
        # Include a final read-only window on normal or inconclusive tests,
        # but do not make Ctrl-C wait for more diagnostics.
        error = sys.exc_info()[1]
        if diagnostic_started and (error is None or isinstance(error, PreflightError)):
            try:
                post_cleanup_recovery(target, strict=a.soak_test and error is None)
            except (PreflightError, OSError, ValueError, subprocess.SubprocessError):
                if error is None:
                    raise
                say("Post-cleanup observation unavailable; verified cleanup remains in effect.")
    if a.soak_test:
        say("SOAK ACCEPTANCE INCLUDING VERIFIED CLEANUP: PASS")

if __name__ == "__main__":
    try:
        if len(sys.argv) == 3 and sys.argv[1] in ("route", "cleanup", "rollback"):
            root = Path(sys.argv[2])
            action = sys.argv[1]
            if action == "route":
                route(root)
            elif action == "cleanup":
                cleanup(root)
            elif action == "rollback":
                _, unit, _ = load_scope(root)
                stop_and_cleanup(root, unit)
            else:
                raise ValueError("invalid subprocess action")
        else:
            main()
    except KeyboardInterrupt:
        say("Test interrupted.")
        sys.exit(130)
    except PreflightError as exc:
        say("Test stopped: " + str(exc))
        sys.exit(1)
    except (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError):
        say("Test stopped: local command or file operation failed; check cleanup status.")
        sys.exit(1)

