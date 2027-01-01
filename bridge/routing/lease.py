"""Opt-in, bounded gateway lab: divert only while an HA message is active.

Independent of the unprivileged bridge. No forwarding or vendor HTTP access.
Optional gateway-side hostname resolution; no DNS interception.
Requires Linux nftables and an explicitly authorized dedicated gateway.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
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
import socket
import stat
import subprocess
import sys
import time
from uuid import UUID

import flightwall_trust

POLL_SECONDS = 1
HTTP_TIMEOUT = 2
LEASE_SECONDS = 5
MAX_STATUS = 8192
NFT = '/usr/sbin/nft'
IP = '/usr/sbin/ip'
GETENT = '/usr/bin/getent'
API_HOSTNAME = 'api.theflightwall.com'
DNS_TIMEOUT = 2
DNS_REFRESH_SECONDS = 10
DNS_MAX_AGE_SECONDS = 15
DNS_RETRY_SECONDS = 5
NFT_TIMEOUT = 2
LOCK = '/run/flightwall-routing-lab.lock'
# Linux abstract sockets share the host network namespace across containers.
GATEWAY_LOCK = '\0flightwall-routing-controller-v1'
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


def public_targets(values):
    if type(values) not in (list, tuple) or not 1 <= len(values) <= 8:
        raise ValueError('bounded public IPv4 allowlist required')
    if any(type(value) is not str for value in values):
        raise ValueError('IPv4 strings required')
    ips = tuple(ipaddress.IPv4Address(value) for value in values)
    if len(set(ips)) != len(ips) or any(
            not ip.is_global or ip.is_multicast or ip.is_reserved for ip in ips):
        raise ValueError('distinct unicast public destinations required')
    return tuple(str(ip) for ip in ips)


def resolve_targets(hostname):
    """Resolve only the enrolled vendor hostname via the gateway system resolver.

    getent's ahostsv4 output repeats addresses for socket types. This is a
    bounded local freshness check, not a claim about authoritative DNS TTLs.
    """
    if hostname != API_HOSTNAME:
        raise ValueError('unsupported API hostname')
    result = subprocess.run([GETENT, 'ahostsv4', hostname], check=True,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=DNS_TIMEOUT)
    if not 0 < len(result.stdout) <= 4096:
        raise ValueError('invalid resolver output length')
    addresses = set()
    for line in result.stdout.decode('ascii').splitlines():
        parts = line.split()
        if not 2 <= len(parts) <= 3 or parts[1] not in ('STREAM', 'DGRAM', 'RAW'):
            raise ValueError('invalid resolver result')
        # Validate every row, including repeated socket types. Do not filter
        # private/malformed results out of a mixed answer and keep the rest.
        addresses.add(public_targets([parts[0]])[0])
        if len(addresses) > 8:
            raise ValueError('too many upstream addresses')
    return public_targets(tuple(sorted(addresses)))


def resolver_failure_category(error):
    """Return a fixed, sanitized diagnostic; never log resolver output."""
    if isinstance(error, (TimeoutError, subprocess.TimeoutExpired)):
        return 'timeout'
    if isinstance(error, subprocess.CalledProcessError):
        return 'lookup failed'
    if isinstance(error, (ValueError, TypeError)):
        return 'invalid result'
    return 'resolver unavailable'


class DnsScope:
    """Fresh, validated address snapshot; never retain the previous set on failure."""

    def __init__(self, hostname, *, clock=time.monotonic, resolve=resolve_targets):
        if hostname != API_HOSTNAME:
            raise ValueError('unsupported API hostname')
        self.hostname = hostname
        self.clock = clock
        self.resolve = resolve
        self.addresses = ()
        self.deadline = 0
        self.next_refresh = clock()
        self.reported = None

    def current(self):
        started = self.clock()
        if started >= self.next_refresh:
            reason = None
            try:
                addresses = public_targets(self.resolve(self.hostname))
                if self.clock() - started >= DNS_TIMEOUT:
                    raise TimeoutError('resolver deadline exceeded')
            except (OSError, ValueError, TypeError, subprocess.SubprocessError) as error:
                reason = resolver_failure_category(error)
                self.addresses = ()
                self.deadline = 0
                self.next_refresh = self.clock() + DNS_RETRY_SECONDS
            else:
                self.addresses = tuple(sorted(addresses))
                self.deadline = started + DNS_MAX_AGE_SECONDS
                self.next_refresh = started + DNS_REFRESH_SECONDS
            report = (self.addresses, reason)
            if self.reported != report:
                self.reported = report
                print(f'API hostname scope available: {len(self.addresses)} public addresses'
                      if self.addresses else 'API hostname scope unavailable; normal routing',
                      flush=True)
                if not self.addresses:
                    print(f'API hostname lookup failure category: {reason}', flush=True)
        if self.clock() >= self.deadline:
            return (), 0
        return self.addresses, self.deadline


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
    api_hostname: str | None = None

    @classmethod
    def load(cls, path):
        raw = strict_json(read_private(path, 8192))
        required = {'interface', 'device', 'listener', 'device_port',
                    'control', 'control_port', 'display_id', 'ca_file', 'token_file'}
        if type(raw) is not dict or raw.keys() not in (required | {'destinations'}, required | {'api_hostname'}):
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
        hostname = None
        if 'api_hostname' in raw:
            hostname = raw['api_hostname']
            if hostname != API_HOSTNAME:
                raise ValueError('unsupported API hostname')
            addresses = ()
        else:
            if type(raw['destinations']) is not list:
                raise ValueError('explicit upstream IPv4 allowlist required')
            addresses = public_targets(raw['destinations'])
        if not uuid4_string(raw['display_id']):
            raise ValueError('invalid display ID')
        for key in ('ca_file', 'token_file'):
            if not Path(raw[key]).is_absolute():
                raise ValueError('absolute file path required')
        token = read_private(raw['token_file'], 256).decode('ascii').strip()
        if not re.fullmatch(r'[A-Za-z0-9_-]{43,128}', token):
            raise ValueError('invalid token')
        return cls(raw['interface'], device, listener, raw['device_port'], addresses,
                   control, raw['control_port'], raw['display_id'], raw['ca_file'], token, hostname)


def lease_for(status, display_id, elapsed):
    """Invalid/stale/idle state never authorizes a lease. Subtract time spent reading."""
    if (type(status) is not dict or status.get('id') != display_id
            or status.get('desired_state') != 'message'):
        return 0
    remaining = status.get('routing_remaining_seconds', status.get('remaining_seconds'))
    if (type(remaining) not in (float, int) or not 0 < remaining <= 3600
            or not math.isfinite(remaining) or not 0 <= elapsed < HTTP_TIMEOUT):
        return 0
    return max(0, min(LEASE_SECONDS * 1000, int((remaining - elapsed) * 1000)))


class StatusClient:
    def __init__(self, config, *, attestor=None):
        self.config = config
        self.attestor = attestor
        self.ssl_context = None
        self._ca_data = None
        self._refresh_trust()

    def _refresh_trust(self):
        data = flightwall_trust.read_bundle(Path(self.config.ca_file))
        if data != self._ca_data:
            # Assign only after the entire replacement bundle validates.
            context = flightwall_trust.combined_context(data)
            self.ssl_context, self._ca_data = context, data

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
            self._refresh_trust()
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
            peer_leaf = conn.sock.getpeercert(binary_form=True) if conn.sock else None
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
            if self.attestor is not None:
                try:
                    self.attestor.observe(status, self.ssl_context, peer_leaf)
                except (OSError, ValueError, TypeError, KeyError, RecursionError):
                    # Proof is optional. Bad or incomplete local maintenance
                    # state must not change ordinary routing decisions.
                    pass
            return lease_for(status, cfg.display_id, time.monotonic() - start)
        finally:
            conn.close()


class NftLease:
    """One uniquely named table; no flush/delete operations outside that table.

    Kernel timeout is the fail-open guard even if this process is SIGKILLed.
    Applies to new connections; established NAT mappings follow conntrack.
    """

    def __init__(self, config, *, apply=None, owner_marker=None):
        self.config = config
        if owner_marker is not None and not re.fullmatch(r"owner_[0-9a-f]{16}", owner_marker):
            raise ValueError("invalid owner marker")
        self.owner_marker = owner_marker
        self.table = 'flightwall_lab_' + secrets.token_hex(8)
        self.apply = apply or self._apply
        self.created = False

    @staticmethod
    def _apply(batch):
        subprocess.run([NFT, '-f', '-'], input=batch, text=True, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=NFT_TIMEOUT)

    def _scope_rules(self):
        c, t = self.config, self.table
        return (f'add rule ip {t} preroute iifname "{c.interface}" ip saddr {c.device} '
                f'ip daddr @active_targets tcp dport 80 dnat to {c.listener}:{c.device_port}\n')

    def start(self):
        t = self.table
        batch = (f'create table ip {t}\n'
                 f'add set ip {t} active_targets {{ type ipv4_addr; flags timeout; }}\n'
                 f'add chain ip {t} preroute {{ type nat hook prerouting priority -101; policy accept; }}\n'
                 + self._scope_rules())
        if self.owner_marker is not None:
            batch += f'add chain ip {t} {self.owner_marker}\n'
        self.apply(batch)
        self.created = True

    def renew(self, milliseconds, *, destinations=None):
        if not self.created or type(milliseconds) is not int or not 0 <= milliseconds <= LEASE_SECONDS * 1000:
            raise ValueError('invalid lease')
        if self.config.api_hostname is not None:
            if destinations is None:
                raise ValueError('dynamic scope snapshot required')
            if destinations or milliseconds:
                destinations = public_targets(destinations)
        else:
            if destinations is not None:
                raise ValueError('static scope cannot be replaced')
            destinations = self.config.destinations
        # Clear and replace atomically; a failed batch leaves only the previous
        # short kernel lease, never an unlimited rule.
        batch = f'flush set ip {self.table} active_targets\n'
        if milliseconds:
            elements = ', '.join(f'{ip} timeout {milliseconds}ms' for ip in destinations)
            batch += f'add element ip {self.table} active_targets {{ {elements} }}\n'
        self.apply(batch)

    def close(self):
        if self.created:
            self.apply(f'delete table ip {self.table}\n')
            self.created = False


@contextmanager
def gateway_guard():
    # Linux abstract sockets share the host network namespace and release
    # on process death. The pure lease loop remains independently testable.
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as guard:
        guard.bind(GATEWAY_LOCK)
        yield


def run(config, duration, *, client=None, route=None, clock=time.monotonic,
        sleep=time.sleep, stopped=lambda: False, resolve=resolve_targets):
    client = client or StatusClient(config)
    route = route or NftLease(config)
    hostname = getattr(config, 'api_hostname', None)
    scope = DnsScope(hostname, clock=clock, resolve=resolve) if hostname is not None else None
    deadline = None if duration is None else clock() + duration
    route.start()
    active = False
    try:
        print('FlightWall routing service armed; idle route unchanged' if duration is None else
              'FlightWall on-demand routing test armed; idle route unchanged', flush=True)
        while not stopped() and (deadline is None or clock() < deadline):
            started = clock()
            addresses, scope_deadline = scope.current() if scope is not None else ((), 0)
            lease = 0
            if scope is None or addresses:
                try:
                    lease = client.read()
                except (OSError, ValueError, http.client.HTTPException, RecursionError):
                    lease = 0
            if deadline is not None:
                lease = max(0, min(lease, int((deadline - clock()) * 1000)))
            if scope is not None:
                # Account for the bounded nft transaction as well as the DNS
                # and HTTPS round trips. Never extend the DNS snapshot lifetime.
                lease = max(0, min(lease, int((scope_deadline - clock() - NFT_TIMEOUT) * 1000)))
            if stopped():
                lease = 0
            if scope is not None:
                route.renew(lease, destinations=addresses if lease else ())
            else:
                route.renew(lease)
            if bool(lease) != active:
                active = bool(lease)
                print('Local message diversion active' if active else 'Normal flight routing restored for new connections', flush=True)
            delay = POLL_SECONDS - (clock() - started)
            if deadline is not None:
                delay = min(delay, deadline - clock())
            sleep(max(0, delay))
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
            with gateway_guard():
                run(config, args.duration, stopped=lambda: stop)
        finally:
            os.close(fd)
    except (OSError, ValueError, TypeError, RecursionError, subprocess.SubprocessError):
        print('Routing test stopped: check configuration, TLS and nftables; any installed target lease expires independently', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
