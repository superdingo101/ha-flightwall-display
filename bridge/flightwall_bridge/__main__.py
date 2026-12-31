"""Unprivileged FlightWall server; finite lab mode by default. Network provisioning is external."""
from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import logging
import os
from pathlib import Path
import signal
import ssl
import stat
import sys

from aiohttp import web

from .server import Enrollment, make_apps
from .rotation_exchange import RotationExchange
from .tls import ReloadableTLS

LOCAL_NETWORKS = tuple(
    ipaddress.IPv4Network(net)
    for net in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


def local_address(value: str) -> ipaddress.IPv4Address:
    address = ipaddress.IPv4Address(value)
    if not any(address in net for net in LOCAL_NETWORKS):
        raise ValueError("must bind a specific loopback or private IPv4 address")
    return address


def read_private_token(path: Path) -> str:
    # Refuse links, broad permissions and unbounded files.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "r", encoding="ascii") as file:
        info = os.fstat(file.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
            or info.st_size > 256
        ):
            raise ValueError("token file must be owner-only")
        return file.read(257).strip()


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    lifetime = parser.add_mutually_exclusive_group()
    lifetime.add_argument("--duration", type=int, default=180, choices=range(30, 3601), metavar="30-3600")
    lifetime.add_argument("--service", action="store_true", help="explicitly run until stopped")
    return parser.parse_args(argv)


def load_config(path: Path, *, service=False):
    if service:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "r", encoding="utf-8") as file:
            info = os.fstat(file.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or
                    info.st_mode & 0o022 or info.st_size > 8192):
                raise ValueError("service configuration must be a bounded root-owned file")
            config = json.loads(file.read(8193))
    else:
        with path.open(encoding="utf-8") as file:
            config = json.loads(file.read(8193))
    required = {"display_id", "label", "device_source", "token_file", "control_bind", "control_port", "device_bind", "device_port"}
    if type(config) is not dict or not required <= config.keys() or config.keys() - required - {"tls_cert", "tls_key", "tls_ca"}:
        raise ValueError("invalid config keys")
    control = local_address(config["control_bind"])
    device = local_address(config["device_bind"])
    source = local_address(config["device_source"])
    for key in ("control_port", "device_port"):
        if type(config[key]) is not int or not 1024 <= config[key] <= 65535:
            raise ValueError("use unprivileged ports")
    if control == device and config["control_port"] == config["device_port"]:
        raise ValueError("listeners must be separate")
    if source.is_loopback != device.is_loopback:
        raise ValueError("device source and listener must share loopback/private scope")
    token = read_private_token(Path(config["token_file"]))
    enrollment = Enrollment(config["display_id"], config["label"], str(source), token)
    cert, key = config.get("tls_cert"), config.get("tls_key")
    if bool(cert) != bool(key) or ((service or not control.is_loopback) and not cert):
        raise ValueError("non-loopback control requires TLS certificate and key")
    context = None
    ca = config.get("tls_ca")
    if "tls_ca" in config:
        if (not service or type(ca) is not str or not ca or
                cert != "/config/tls/cert.pem" or key != "/config/tls/key.pem" or
                ca != "/config/ca.pem"):
            raise ValueError("invalid reloadable TLS configuration")
        context = ReloadableTLS(Path(cert).parent, Path(ca), str(control))
    elif cert:
        if service:
            for name, owner, forbidden in ((cert, 0, 0o022), (key, os.getuid(), 0o077)):
                info = Path(name).lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != owner or
                        info.st_mode & forbidden or not 0 < info.st_size <= 32768):
                    raise ValueError("invalid service TLS file")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
    return enrollment, str(control), config["control_port"], str(device), config["device_port"], context


async def run(settings, duration):
    enrollment, control_host, control_port, device_host, device_port, tls = settings
    exchange = None
    if os.environ.get("FLIGHTWALL_ROTATION_EXCHANGE") == "1":
        if not isinstance(tls, ReloadableTLS) or duration is not None:
            raise ValueError("rotation exchange requires persistent verified TLS")
        exchange = RotationExchange(Path("/exchange"), Path("/config/rotation-challenge.json"))
    control, data = make_apps(
        enrollment, tls_status=tls.status if isinstance(tls, ReloadableTLS) else None,
        tls_rotation_bundle=tls.rotation_bundle if isinstance(tls, ReloadableTLS) else None,
        rotation_exchange=exchange,
    )
    runners = [
        web.AppRunner(
            app, access_log=None, keepalive_timeout=15, auto_decompress=False,
            handler_cancellation=True, shutdown_timeout=5,
        )
        for app in (control, data)
    ]
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    try:
        for runner in runners:
            await runner.setup()
        await web.TCPSite(runners[0], control_host, control_port, ssl_context=tls.listener if isinstance(tls, ReloadableTLS) else tls).start()
        await web.TCPSite(runners[1], device_host, device_port).start()
        print("FlightWall service listeners ready" if duration is None else
              "FlightWall lab listeners ready; network configuration unchanged", flush=True)
        try:
            await asyncio.wait_for(stop.wait(), timeout=duration)
        except asyncio.TimeoutError:
            pass
    finally:
        for runner in reversed(runners):
            await runner.cleanup()
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.remove_signal_handler(sig)
        print("FlightWall lab listeners stopped; restore any owner-managed diversion independently", flush=True)


def main(argv=None):
    # No private request paths, credentials or exception traces in normal logs.
    logging.getLogger("aiohttp.server").disabled = True
    if os.geteuid() == 0:
        print("Run the laboratory bridge as an unprivileged user", file=sys.stderr)
        return 2
    args = parse_args(argv)
    try:
        settings = load_config(args.config, service=args.service)
        asyncio.run(run(settings, None if args.service else args.duration))
    except (ValueError, TypeError, OSError, RuntimeError):
        print("FlightWall lab startup failed: check private configuration, TLS and listener availability", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

