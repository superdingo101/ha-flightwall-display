"""Opt-in persistent routing controller, sharing the tested short-lease loop."""
from __future__ import annotations

import argparse
import json
import ipaddress
import os
from pathlib import Path
import re
import secrets
import signal
import stat
import subprocess
import sys

from . import attestation, lease

IDENTITY = 'owner-id'


def owner_identity(state: Path) -> str:
    info = state.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError('state must be a private root-owned directory')
    path = state / IDENTITY
    try:
        value = lease.read_private(path, 32).decode('ascii')
    except FileNotFoundError:
        value = secrets.token_hex(16)
        # Durable identity BEFORE any kernel change. An interrupted partial
        # write refuses startup rather than guessing which table is ours.
        with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW |
                               os.O_WRONLY, 0o600), 'w', encoding='ascii') as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
        fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    if not re.fullmatch(r'[0-9a-f]{32}', value):
        raise ValueError('invalid persisted routing identity')
    return value


def nft_objects(*args):
    result = subprocess.run([lease.NFT, '-j', *args], check=True, capture_output=True,
                            timeout=lease.NFT_TIMEOUT)
    data = json.loads(result.stdout)
    if not isinstance(data, dict) or not isinstance(data.get('nftables'), list):
        raise ValueError('invalid nftables response')
    return data['nftables']


class OwnedLease(lease.NftLease):
    """Recover only our table, proved by a durable ID and an unhooked marker.

    Never delete another table solely because its name has our prefix. Refuse
    ambiguous state; the existing target set expires even if recovery fails.
    """
    def __init__(self, config, state, *, query=nft_objects, apply=None, identity=owner_identity):
        super().__init__(config, apply=apply)
        self.state = state
        self.query = query
        self.identity = identity

    def _tables(self):
        return [item['table'] for item in self.query('list', 'tables') if 'table' in item]

    def _remove_owned(self):
        named = [t for t in self._tables() if t.get('name') == self.table]
        if not named:
            self.created = False
            return
        if len(named) != 1 or named[0].get('family') != 'ip':
            raise ValueError('ambiguous routing table identity')
        objects = self.query('list', 'table', 'ip', self.table)
        markers = [obj['chain'] for obj in objects if 'chain' in obj
                   and obj['chain'].get('name') == self.owner_marker]
        if (len(markers) != 1 or markers[0].get('family') != 'ip' or
                markers[0].get('table') != self.table or 'hook' in markers[0]):
            raise ValueError('routing table ownership not established')
        self.apply(f'delete table ip {self.table}\n')
        self.created = False

    def start(self):
        # Called only with the shared network-namespace lock held.
        ident = self.identity(self.state)
        if not re.fullmatch(r'[0-9a-f]{32}', ident):
            raise ValueError('invalid owner identity')
        self.table = 'flightwall_lab_' + ident[:16]
        self.owner_marker = 'owner_' + ident[16:]
        if any(t.get('name', '').startswith('flightwall_lab_')
               and t.get('name') != self.table for t in self._tables()):
            raise ValueError('another FlightWall routing table exists')
        self._remove_owned()
        super().start()

    def close(self):
        if self.created:
            self._remove_owned()


def verify_gateway(config):
    """Validate the explicit dedicated-device topology before any routing table.

    The Compose certificate service has no host network access. Put the
    network preflight here, in the already authorized gateway controller.
    """
    def ip(*args):
        return json.loads(subprocess.run([lease.IP, '-j', '-4', *args],
                                        check=True, capture_output=True,
                                        timeout=lease.NFT_TIMEOUT).stdout)

    addresses = ip('addr', 'show')
    ingress = [a for a in addresses if a.get('ifname') == config.interface
               and 'UP' in a.get('flags', [])]
    if len(ingress) != 1:
        raise ValueError('dedicated ingress is not up')
    infos = [i for i in ingress[0]['addr_info'] if i.get('local') == config.listener]
    if len(infos) != 1:
        raise ValueError('ingress address not assigned')
    subnet = ipaddress.IPv4Network(f'{config.listener}/{infos[0]["prefixlen"]}', strict=False)
    device, control = map(ipaddress.IPv4Address, (config.device, config.control))
    if (device not in subnet or device in (subnet.network_address, subnet.broadcast_address)
            or control in subnet):
        raise ValueError('device and control LAN must be separate')
    if not any(a.get('ifname') != config.interface and 'UP' in a.get('flags', [])
               and any(i.get('local') == config.control for i in a.get('addr_info', []))
               for a in addresses):
        raise ValueError('control LAN address not assigned')
    routes = ip('route', 'get', config.device)
    if (len(routes) != 1 or routes[0].get('dev') != config.interface
            or 'gateway' in routes[0]):
        raise ValueError('device must be directly routed through dedicated ingress')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True, type=Path)
    parser.add_argument('--state-dir', required=True, type=Path)
    parser.add_argument('--duration', type=int, metavar='30-1800',
                        help='optional independent finite trial lifetime in seconds')
    parser.add_argument('--strict-gateway', action='store_true',
                        help='validate dedicated gateway topology at startup')
    args = parser.parse_args(argv)
    if args.duration is not None and not 30 <= args.duration <= 1800:
        parser.error('trial duration must be 30-1800 seconds')
    if os.geteuid() != 0:
        parser.error('requires an explicitly authorized gateway administrator')
    stopped = False

    def stop(*_):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        config = lease.Settings.load(args.config)
        if config.api_hostname != lease.API_HOSTNAME:
            raise ValueError('persistent mode requires authorized hostname scope')
        # Public CA is not a secret, but the controller must not trust a
        # service-user writable CA or a symlink to a different trust root.
        info = Path(config.ca_file).lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or
                info.st_mode & 0o022 or not 0 < info.st_size <= 32768):
            raise ValueError('invalid CA file')
        lease.verify_ingress(config)
        if args.strict_gateway:
            verify_gateway(config)
        try:
            proof = attestation.RotationAttestor(args.state_dir, config.display_id)
        except (OSError, ValueError):
            # Maintenance evidence is optional; routing still fails open on
            # its own short lease and must not depend on proof availability.
            print('Rotation proof unavailable; normal routing continues.', flush=True)
            proof = None
        with lease.gateway_guard():
            lease.run(config, args.duration, client=lease.StatusClient(config, attestor=proof),
                      route=OwnedLease(config, args.state_dir),
                      stopped=lambda: stopped)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError):
        print('Routing service stopped: check configuration, TLS, ownership and nftables; any target lease expires independently',
              file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
