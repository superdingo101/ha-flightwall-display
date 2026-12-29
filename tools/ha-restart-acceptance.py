#!/usr/bin/env python3
"""Owner-run restart of the explicitly disposable daylight-ha-test container."""
import argparse
import getpass
import http.client
import json
import math
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from uuid import UUID

CONTAINER = "daylight-ha-test"
DOMAIN = "flightwall_display"
PORT = 8124
TTL = 180
MESSAGE = "HA RESTART TEST"
MAX_RESPONSE = 262144


class AcceptanceError(Exception):
    pass


class NotReady(Exception):
    pass


def require(condition, message):
    if not condition:
        raise AcceptanceError(message)


def say(message):
    print(message, flush=True)


def docker(*args, timeout=8):
    return subprocess.run(("docker", *args), capture_output=True, text=True,
                          check=True, timeout=timeout).stdout


def inspect_container(config, identity=CONTAINER):
    values = json.loads(docker("inspect", "--type", "container", identity))
    require(isinstance(values, list) and len(values) == 1, "test container not unique")
    value = values[0]
    require(value["Name"] == "/" + CONTAINER
            and re.fullmatch(r"[a-f0-9]{64}", value["Id"]) is not None
            and (identity == CONTAINER or value["Id"] == identity)
            and value["State"]["Running"] is True
            and value["State"]["Pid"] > 0,
            "disposable test container identity or running state not verified")
    mounts = [m for m in value["Mounts"] if m["Destination"] == "/config"]
    require(len(mounts) == 1 and mounts[0]["Type"] == "bind"
            and Path(mounts[0]["Source"]).resolve() == config,
            "disposable /config bind mount not verified")
    return value


def verify_local_listener(container):
    """Never transmit the HA credential until the local listener is scoped."""
    if container["HostConfig"]["NetworkMode"] == "host":
        output = subprocess.run(("ss", "-H", "-ltnp", f"sport = :{PORT}"),
                                text=True, capture_output=True, check=True, timeout=5).stdout
        rows = [line for line in output.splitlines() if line.strip()]
        if not rows:
            raise NotReady()
        # Every listener on this test port must belong to the test container,
        # including any IPv6 wildcard listener on a host-network container.
        pids = set(re.findall(r"\bpid=(\d+),", output))
        top = docker("top", container["Id"], "-eo", "pid")
        members = {p.strip() for p in top.splitlines() if p.strip().isdecimal()}
        require(pids and all(re.search(r"\bpid=\d+,", row) for row in rows)
                and pids <= members, "port 8124 listener is not exclusively the disposable HA")
    else:
        bindings = container["NetworkSettings"]["Ports"] or {}
        matching = [b for key, entries in bindings.items() if key.endswith("/tcp")
                    for b in entries or [] if b["HostPort"] == str(PORT)
                    and b["HostIp"] in ("0.0.0.0", "127.0.0.1")]
        require(len(matching) == 1, "disposable HA loopback port mapping not verified")


def load_registry(config, name, key):
    # Read only these three known test registries, never auth/token stores.
    path = config / ".storage" / name
    require(path.is_file() and not path.is_symlink() and path.stat().st_size <= 16 * 1024 * 1024,
            "test registry missing or too large")
    with path.open(encoding="utf-8") as file:
        return json.load(file)["data"][key]


def enrollment(config, endpoint):
    entries = [e for e in load_registry(config, "core.config_entries", "entries")
               if e.get("domain") == DOMAIN and e.get("data", {}).get("endpoint") == endpoint]
    require(len(entries) == 1, "expected exactly one physical FlightWall test enrollment")
    entry = entries[0]
    ident, display = entry["entry_id"], entry["data"]["display_id"]
    require(str(UUID(display, version=4)) == display
            and isinstance(ident, str) and re.fullmatch(r"[a-zA-Z0-9]{16,64}", ident),
            "invalid enrolled display identity")
    devices = [d for d in load_registry(config, "core.device_registry", "devices")
               if [DOMAIN, display] in d.get("identifiers", [])
               and (d.get("config_entry_id") == ident or ident in d.get("config_entries", []))]
    require(len(devices) == 1 and re.fullmatch(r"[0-9a-f]{32}", devices[0]["id"]),
            "enrolled HA device not unique")
    entities = [e for e in load_registry(config, "core.entity_registry", "entities")
                if e.get("platform") == DOMAIN and e.get("config_entry_id") == ident
                and e.get("unique_id") == display + "_desired_state" and e.get("disabled_by") is None]
    require(len(entities) == 1 and re.fullmatch(r"sensor\.[a-z0-9_]+", entities[0]["entity_id"]),
            "enrolled diagnostic sensor not unique or enabled")
    return ident, devices[0]["id"], entities[0]["entity_id"]


class HA:
    def __init__(self, token):
        self.token = token

    def request(self, path, body=None):
        # Loopback only; no proxy, redirect, command-line or environment token.
        conn = http.client.HTTPConnection("127.0.0.1", PORT, timeout=4)
        headers = {"Authorization": "Bearer " + self.token, "Accept": "application/json",
                   "Connection": "close"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            conn.request("GET" if body is None else "POST", path,
                         body=None if body is None else json.dumps(body), headers=headers)
            response = conn.getresponse()
            if body is None and response.status in (404, 502, 503):
                raise NotReady()
            require(response.status == 200, "test HA API rejected request; no automatic action retry")
            value = response.read(MAX_RESPONSE + 1)
            require(len(value) <= MAX_RESPONSE, "test HA API response too large")
            return json.loads(value)
        except (OSError, http.client.HTTPException) as error:
            if body is None:
                raise NotReady() from None
            raise AcceptanceError("test HA action transport failed; outcome unknown, not retried") from error
        finally:
            conn.close()

    def state(self, entity):
        result = self.request("/api/states/" + entity)
        require(result.get("entity_id") == entity, "wrong HA entity response")
        if result.get("state") in ("unknown", "unavailable"):
            raise NotReady()
        attributes = result.get("attributes", {})
        require(result.get("state") in ("idle", "message")
                and type(attributes.get("revision")) is int and attributes["revision"] >= 0
                and type(attributes.get("remaining_seconds")) in (int, float)
                and math.isfinite(attributes["remaining_seconds"])
                and attributes["remaining_seconds"] >= 0,
                "invalid diagnostic sensor state")
        return result["state"], attributes

    def verify_config(self, version):
        value = self.request("/api/config")
        require(value.get("config_dir") == "/config" and value.get("version") == version,
                "test HA API version or config directory mismatch")


def await_state(ha, entity, predicate, seconds, guard):
    finish = time.monotonic() + seconds
    while time.monotonic() < finish:
        try:
            guard()
            state, attrs = ha.state(entity)
            if predicate(state, attrs):
                return attrs
        except NotReady:
            pass
        time.sleep(1)
    raise AcceptanceError("expected HA diagnostic state not observed before deadline")


def active_receipt(state, attrs, revision):
    return (state == "message" and attrs["revision"] == revision
            and attrs.get("last_served_revision") == revision
            and 0 < attrs["remaining_seconds"] <= TTL)


def run_acceptance(config, container, ha, version, target, ready):
    entry_id, device_id, entity = target
    identity = container["Id"]
    started_at = container["State"]["StartedAt"]

    def guard(restarted=False):
        current = inspect_container(config, identity)
        require(current["Image"] == container["Image"]
                and (current["State"]["StartedAt"] != started_at) == restarted,
                "test container process identity changed unexpectedly")
        verify_local_listener(current)
        return current

    # User starts this helper before Backup, then authorizes the single run at
    # Backup's ready prompt. No bridge action has been sent at that point.
    ready()
    guard()
    ha.verify_config(version)
    try:
        state, attrs = ha.state(entity)
    except NotReady:
        # Reload only the verified test enrollment (not all integrations).
        ha.request("/api/services/homeassistant/reload_config_entry", {"entry_id": entry_id})
    else:
        require(state == "idle", "test display is already showing a message")
    idle = await_state(ha, entity, lambda s, a: s == "idle" and a["remaining_seconds"] == 0,
                       35, guard)
    guard()
    started = time.monotonic()
    ha.request("/api/services/" + DOMAIN + "/show_message",
               {"device_id": device_id, "line1": MESSAGE, "line2": "SAME MESSAGE", "duration": TTL})
    revision = idle["revision"] + 1
    delivered = await_state(ha, entity, lambda s, a: active_receipt(s, a, revision),
                            45, guard)
    require(delivered["remaining_seconds"] >= TTL - (time.monotonic() - started) - 15,
            "unexpected original HA message lifetime")
    say("HA show action and physical device delivery revision: PASS")
    guard()
    require(time.monotonic() - started < 50, "restart could not begin within test deadline")
    say("=== RESTART ONLY DISPOSABLE HOME ASSISTANT ===")
    # Docker restart is issued once against the already verified immutable ID.
    docker("restart", "--time", "10", identity, timeout=30)
    def restarted_guard():
        current = guard(restarted=True)
        ha.verify_config(version)
        return current
    after = await_state(ha, entity, lambda s, a: active_receipt(s, a, revision),
                        min(78, 110 - (time.monotonic() - started)), restarted_guard)
    elapsed = time.monotonic() - started
    require(elapsed < 110 and elapsed + 5 < TTL
            and after["remaining_seconds"] < delivered["remaining_seconds"]
            and abs(after["remaining_seconds"] - (TTL - elapsed)) <= 15,
            "HA did not read the original decreasing message lifetime")
    say("Same disposable container, new process start time: PASS")
    say("HA reconnected to the original served message and countdown: PASS")
    restarted_guard()
    ha.request("/api/services/" + DOMAIN + "/clear_message", {"device_id": device_id})
    await_state(ha, entity, lambda s, a: s == "idle" and a["revision"] == revision + 1
                and a["remaining_seconds"] == 0, 15, restarted_guard)
    say("HA clear action after restart and idle diagnostic: PASS")
    say("HA RESTART ACTION AND RECONNECTION: PASS")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", required=True)
    parser.add_argument("--config-dir", required=True, type=Path)
    parser.add_argument("--bridge-endpoint", required=True)
    args = parser.parse_args()
    require(os.geteuid() == 0 and socket.gethostname().split(".")[0].lower() == args.host.lower()
            and args.host.lower() == "homeassistant", "run with sudo only on the authorized homeassistant host")
    config = args.config_dir.resolve()
    require(config.name == "config" and config.parent.name == CONTAINER,
            "expected disposable daylight-ha-test config directory")
    require(args.bridge_endpoint == "https://192.168.0.231:18081", "unexpected physical test bridge endpoint")
    container = inspect_container(config)
    verify_local_listener(container)
    version = (config / ".HA_VERSION").read_text().strip()
    require(re.fullmatch(r"202\d\.\d+\.\d+", version), "unexpected HA version file")
    target = enrollment(config, args.bridge_endpoint)
    say(f"Disposable HA {version}, physical test enrollment and local API listener: PASS")
    require(sys.stdin.isatty(), "run interactively; no API credential fallback")
    token = getpass.getpass("Disposable test HA access token (hidden): ").strip()
    require(20 <= len(token) <= 2048 and re.fullmatch(r"[A-Za-z0-9_.-]+", token), "invalid token format")
    ha = HA(token)
    ha.verify_config(version)
    say("Authenticated loopback test HA API: PASS")
    def ready():
        say("Wait for Backup's RUN HA RESTART HELPER prompt.")
        require(input("Type RESTART at that point to authorize the disposable HA restart: ") == "RESTART",
                "restart not authorized")
    run_acceptance(config, container, ha, version, target, ready)


if __name__ == "__main__":
    try:
        main()
    except AcceptanceError as error:
        say("HA restart test stopped: " + str(error))
        sys.exit(1)
    except KeyboardInterrupt:
        say("HA restart test interrupted. Backup has an independent rollback.")
        sys.exit(130)
    except (NotReady, OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError):
        say("HA restart test stopped: local preflight or connection failed; no retry. Backup rollback remains independent.")
        sys.exit(1)
