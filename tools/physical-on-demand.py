#!/usr/bin/env python3
"""Owner-run, bounded physical acceptance on an explicitly enrolled lab gateway."""
import argparse
import fcntl
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time

OLD = ""
MOUNT = Path("/")
DEVICE = ""
LISTENER = ""
CONTROL = ""
INTERFACE = ""
DURATION = 300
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

def route(root):
    # Import only staged, root-owned reviewed source.
    sys.path.insert(0, str(root / "bridge"))
    from routing import lease
    s, _, table = load_scope(root)
    config = lease.Settings.load(str(root / "route.json"))
    lease.verify_ingress(config)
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
        require(table not in tables(), "test table already exists")
        r = lease.NftLease(config)
        r.table = table
        lease.run(config, DURATION, route=r, stopped=lambda: stop)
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

def verify_status(c, ca, token):
    ctx = ssl.create_default_context(cafile=str(ca))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = http.client.HTTPSConnection(CONTROL, c["control_port"], context=ctx, timeout=2)
    try:
        conn.request("GET", "/v1/displays/" + c["display_id"],
                     headers={"Authorization": "Bearer " + token, "Connection": "close"})
        res = conn.getresponse()
        require(res.status == 200, "authenticated status not available")
        value = json.loads(res.read(8193))
        require(value.get("id") == c["display_id"] and value.get("desired_state") == "idle",
                "unexpected initial bridge state")
    finally:
        conn.close()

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
    a = ap.parse_args()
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
    target = discover_target()
    # Root-owned staging; original container, configuration, CA, and HA enrollment untouched.
    root = Path(tempfile.mkdtemp(prefix="flightwall-on-demand.", dir="/run"))
    ident = secrets.token_hex(8)
    unit = "flightwall-on-demand-" + ident
    owner_write(root / "scope.json", json.dumps({"id": ident}))
    script = root / "runner.py"
    shutil.copyfile(__file__, script)
    os.chmod(script, 0o600)
    shutil.copytree(source, root / "bridge", ignore=shutil.ignore_patterns("__pycache__", "tests"))
    for item in (root / "bridge").rglob("*"):
        os.chmod(item, 0o755 if item.is_dir() else 0o644)
    os.chmod(root / "bridge", 0o755)
    owner_write(root / "token", token)
    owner_write(root / "ca.pem", ca.read_text())
    owner_write(root / "route.json", json.dumps({
        "interface": INTERFACE, "device": DEVICE, "listener": LISTENER,
        "device_port": c["device_port"], "destinations": [target],
        "control": CONTROL, "control_port": c["control_port"],
        "display_id": c["display_id"], "ca_file": str(root / "ca.pem"),
        "token_file": str(root / "token"),
    }))
    armed = False
    try:
        say("=== ARM INDEPENDENT ROLLBACK ===")
        # Both the independently scheduled rollback and the service's stop
        # hook can clean this exact randomized test scope.
        cmd("systemd-run", "--unit", unit + "-rollback", "--on-active=390s",
            "/usr/bin/python3", "-I", str(script), "rollback", str(root))
        armed = True
        cmd("docker", "run", "-d", "--name", unit, "--network", "host",
            "--user", f"{st.st_uid}:{st.st_gid}", "--cap-drop=ALL",
            "--security-opt", "no-new-privileges", "--read-only", "--restart=no",
            "--tmpfs", "/tmp:rw,nosuid,nodev,noexec,size=16m",
            "--mount", f"type=bind,source={root / 'bridge' / 'flightwall_bridge'},target=/app/flightwall_bridge,readonly",
            "--mount", f"type=bind,source={MOUNT},target=/lab,readonly",
            "-e", "PYTHONDONTWRITEBYTECODE=1", "-e", "PYTHONPATH=/app",
            "--entrypoint", "python", image, "-m", "flightwall_bridge",
            "--config", "/lab/" + p.name, "--duration", "360")
        for attempt in range(20):
            try:
                verify_status(c, root / "ca.pem", token)
                break
            except (OSError, ValueError, http.client.HTTPException):
                if attempt == 19:
                    raise PreflightError("bridge authenticated HTTPS readiness failed") from None
                time.sleep(1)
        say("Existing HA enrollment and authenticated HTTPS: PASS")
        cmd("systemd-run", "--unit", unit, "--property", "RuntimeMaxSec=310s",
            "--property", "TimeoutStopSec=10s",
            "--property", f"ExecStopPost=/usr/bin/python3 -I {script} cleanup {root}",
            "/usr/bin/python3", "-I", str(script), "route", str(root))
        for _ in range(10):
            if "flightwall_lab_" + ident in tables():
                break
            time.sleep(1)
        else:
            raise PreflightError("controller failed to arm")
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
            for line in result.stdout.splitlines():
                if line in {"FlightWall on-demand routing test armed; idle route unchanged",
                            "Local message diversion active",
                            "Normal flight routing restored for new connections",
                            "Temporary route table removed"}:
                    say(line)
        shutil.rmtree(root)
        say("Original bridge and HA enrollment preserved.")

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
