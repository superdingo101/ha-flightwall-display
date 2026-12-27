"""Opt-in, bounded gateway lab: divert only while an HA message is active.

Independent of the unprivileged bridge. No forwarding, DNS, or vendor access.
Requires Linux nftables and an explicitly authorized dedicated gateway.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import http.client
import fcntl
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import secrets
import signal
import ssl
import stat
import subprocess
import sys
import time
from uuid import UUID

POLL_SECONDS = 1
HTTP_TIMEOUT = 2
LEASE_SECONDS = 5
MAX_STATUS = 8192
NFT = '/usr/sbin/nft'
IP = '/usr/sbin/ip'
LOCK = '/run/flightwall-routing-lab.lock'
PRIVATE = tuple(ipaddress.IPv4Network(s) for s in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))


def strict_json(data):
    def pairs(entries):
        result = {}
        for key, value in entries:
            if key in result:
                raise ValueError('duplicate key')
            result[key] = value
        return result

    def reject_constant(_):
        raise ValueError('nonfinite value')

    return json.loads(data, object_pairs_hook=pairs, parse_constant=reject_constant)


def private_ip(value):
    ip = ipaddress.IPv4Address(value)
    if not any(ip in net for net in PRIVATE):
        raise ValueError('expected private IPv4 address')
    return str(ip)


def uuid4_string(value):
    return type(value) is str and str(UUID(value, version=4)) == value


def read_private(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_size > limit):
            raise ValueError('expected bounded owner-only file')
        data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError('file too large')
        return data


@dataclass(frozen=True)
class Settings:
    interface: str
    device: str
    listener: str
    device_port: int
    destinations: tuple[str, ...]
    control: str
    control_port: int
    display_id: str
    ca_file: str
    token: str = field(repr=False)

    @classmethod
    def load(cls, path):
        raw = strict_json(read_private(path, 8192))
        required = {'interface', 'device', 'listener', 'device_port', 'destinations',
                    'control', 'control_port', 'display_id', 'ca_file', 'token_file'}
        if type(raw) is not dict or raw.keys() != required:
            raise ValueError('invalid configuration keys')
        if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', raw['interface']) or raw['interface'] == 'lo':
            raise ValueError('dedicated ingress interface required')
        device, listener, control = (private_ip(raw[k]) for k in ('device', 'listener', 'control'))
        if device in (listener, control):
            raise ValueError('device and gateway addresses must differ')
        for key in ('device_port', 'control_port'):
            if type(raw[key]) is not int or not 1024 <= raw[key] <= 65535:
                raise ValueError('unprivileged port required')
        if listener == control and raw['device_port'] == raw['control_port']:
            raise ValueError('distinct listeners required')
        destinations = raw['destinations']
        if type(destinations) is not list or not 1 <= len(destinations) <= 8:
            raise ValueError('explicit upstream IPv4 allowlist required')
        addresses = tuple(str(ipaddress.IPv4Address(ip)) for ip in destinations)
        if len(set(addresses)) != len(addresses) or any(not ipaddress.IPv4Address(ip).is_global or ipaddress.IPv4Address(ip).is_multicast for ip in addresses):
            raise ValueError('distinct unicast public destinations required')
        if not uuid4_string(raw['display_id']):
            raise ValueError('invalid display ID')
        for key in ('ca_file', 'token_file'):
            if not Path(raw[key]).is_absolute():
                raise ValueError('absolute file path required')
        token = read_private(raw['token_file'], 256).decode('ascii').strip()
        if not re.fullmatch(r'[A-Za-z0-9_-]{43,128}', token):
            raise ValueError('invalid token')
        return cls(raw['interface'], device, listener, raw['device_port'], addresses,
                   control, raw['control_port'], raw['display_id'], raw['ca_file'], token)


def lease_for(status, display_id, elapsed):
    """Invalid/stale/idle state never authorizes a lease. Subtract time spent reading."""
    if (type(status) is not dict or status.get('id') != display_id
            or status.get('desired_state') != 'message'):
        return 0
    remaining = status.get('remaining_seconds')
    if (type(remaining) not in (float, int) or not 0 < remaining <= 3600
            or not math.isfinite(remaining) or not 0 <= elapsed < HTTP_TIMEOUT):
        return 0
    return max(0, min(LEASE_SECONDS * 1000, int((remaining - elapsed) * 1000)))


class StatusClient:
    def __init__(self, config):
        self.config = config
        self.ssl_context = ssl.create_default_context(cafile=config.ca_file)
        self.ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2

    def read(self):
        # This standalone Linux controller runs on the main thread and owns
        # SIGALRM. Socket timeouts alone cannot bound slow-drip headers or
        # TLS records. Interrupt the whole exchange with a wall-time deadline.
        if signal.getitimer(signal.ITIMER_REAL) != (0.0, 0.0):
            raise ValueError('status request requires an unused real-time timer')

        def timeout(*_):
            raise TimeoutError('status deadline')

        previous = signal.signal(signal.SIGALRM, timeout)
        try:
            start = time.monotonic()
            signal.setitimer(signal.ITIMER_REAL, HTTP_TIMEOUT)
            return self._read(start)
        except TimeoutError:
            return 0
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous)

    def _read(self, start):
        cfg = self.config
        conn = http.client.HTTPSConnection(cfg.control, cfg.control_port,
                                            timeout=HTTP_TIMEOUT, context=self.ssl_context)
        try:
            conn.request('GET', f'/v1/displays/{cfg.display_id}', headers={
                'Authorization': 'Bearer ' + cfg.token, 'Accept': 'application/json',
                'Connection': 'close',
            })
            response = conn.getresponse()
            if response.status != 200 or response.getheader('Content-Type', '').split(';')[0] != 'application/json':
                return 0
            # read1 limits each underlying read; enforce an overall deadline as well.
            data = bytearray()
            while len(data) <= MAX_STATUS:
                if time.monotonic() - start >= HTTP_TIMEOUT:
                    return 0
                chunk = response.read1(min(4096, MAX_STATUS + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
            if len(data) > MAX_STATUS:
                return 0
            status = strict_json(data)
            return lease_for(status, cfg.display_id, time.monotonic() - start)
        finally:
            conn.close()


class NftLease:
    """One uniquely named table; no flush/delete operations outside that table.

    Kernel timeout is the fail-open guard even if this process is SIGKILLed.
    Applies to new connections; established NAT mappings follow conntrack.
    """

    def __init__(self, config, *, apply=None):
        self.config = config
        self.table = 'flightwall_lab_' + secrets.token_hex(8)
        self.apply = apply or self._apply
        self.created = False

    @staticmethod
    def _apply(batch):
        subprocess.run([NFT, '-f', '-'], input=batch, text=True, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=2)

    def start(self):
        c, t = self.config, self.table
        self.apply(f'create table ip {t}\n'
                   f'add set ip {t} active_targets {{ type ipv4_addr; flags timeout; }}\n'
                   f'add chain ip {t} preroute {{ type nat hook prerouting priority -101; policy accept; }}\n'
                   f'add rule ip {t} preroute iifname "{c.interface}" ip saddr {c.device} '
                   f'ip daddr @active_targets tcp dport 80 dnat to {c.listener}:{c.device_port}\n')
        self.created = True

    def renew(self, milliseconds):
        if not self.created or type(milliseconds) is not int or not 0 <= milliseconds <= LEASE_SECONDS * 1000:
            raise ValueError('invalid lease')
        # Clear and replace atomically; a failed batch leaves only the previous
        # short kernel lease, never an unlimited rule.
        batch = f'flush set ip {self.table} active_targets\n'
        if milliseconds:
            elements = ', '.join(f'{ip} timeout {milliseconds}ms' for ip in self.config.destinations)
            batch += f'add element ip {self.table} active_targets {{ {elements} }}\n'
        self.apply(batch)

    def close(self):
        if self.created:
            self.apply(f'delete table ip {self.table}\n')
            self.created = False


def run(config, duration, *, client=None, route=None, clock=time.monotonic, sleep=time.sleep, stopped=lambda: False):
    client = client or StatusClient(config)
    route = route or NftLease(config)
    deadline = clock() + duration
    route.start()
    active = False
    try:
        print('FlightWall on-demand routing test armed; idle route unchanged', flush=True)
        while not stopped() and clock() < deadline:
            started = clock()
            try:
                lease = client.read()
            except (OSError, ValueError, http.client.HTTPException, RecursionError):
                lease = 0
            lease = max(0, min(lease, int((deadline - clock()) * 1000)))
            if stopped():
                lease = 0
            route.renew(lease)
            if bool(lease) != active:
                active = bool(lease)
                print('Local message diversion active' if active else 'Normal flight routing restored for new connections', flush=True)
            sleep(max(0, min(POLL_SECONDS - (clock() - started), deadline - clock())))
    finally:
        route.close()
        print('Temporary route table removed', flush=True)


def verify_ingress(config):
    result = subprocess.run([IP, '-j', '-4', 'addr', 'show', 'dev', config.interface],
                            check=True, capture_output=True, timeout=2)
    addresses = json.loads(result.stdout)
    if len(addresses) != 1 or 'UP' not in addresses[0].get('flags', []):
        raise ValueError('ingress interface not up')
    if not any(info.get('local') == config.listener for info in addresses[0].get('addr_info', [])):
        raise ValueError('device listener address must be assigned to ingress')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True)
    parser.add_argument('--duration', type=int, default=300, choices=range(30, 601), metavar='30-600')
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        parser.error('run only as a gateway administrator after reviewing scope')
    stop = False

    def handle(*_):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, handle)
    signal.signal(signal.SIGINT, handle)
    try:
        config = Settings.load(args.config)
        verify_ingress(config)
        fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
                raise ValueError('unsafe lock')
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            run(config, args.duration, stopped=lambda: stop)
        finally:
            os.close(fd)
    except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        print('Routing test stopped: check configuration, TLS and nftables; any installed target lease expires independently', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
