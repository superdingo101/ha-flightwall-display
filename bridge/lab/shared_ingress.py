"""Shared Ethernet packet-scope experiment, not a deployment mode.

Only the isolated test harness instantiates this class. The released settings
loader and controller do not select it; it does not configure DHCP, forwarding,
neighbor tables, listener bindings or migration. A MAC/IP pair is a scope guard,
not an authentication mechanism.
"""
from __future__ import annotations

import re

from routing.lease import NftLease, Settings, private_ip, public_targets, API_HOSTNAME


class SharedIngressLabLease(NftLease):
    """Atomically install diversion and a narrowly scoped IPv4 input guard.

    The only allowed device-listener traffic is TCP/80 diverted from the
    enrolled ingress and peer to a currently leased original destination.
    Direct access is blocked even while idle. Other local ports and forwarded
    traffic are unaffected. The guard remains if the controller dies, but the
    timed target set independently expires. As this is a lab-only lease, its
    listener must be removed before deleting the guard on a real network.
    """

    def __init__(self, config, device_mac, *, apply=None):
        if (not isinstance(config, Settings)
                or not isinstance(config.interface, str)
                or not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', config.interface)
                or config.interface == 'lo'):
            raise ValueError('explicit Ethernet ingress required')
        for address in (config.device, config.listener, config.control):
            if not isinstance(address, str) or private_ip(address) != address:
                raise ValueError('canonical private IPv4 address required')
        if config.device in (config.listener, config.control):
            raise ValueError('device and gateway addresses must differ')
        for port in (config.device_port, config.control_port):
            if type(port) is not int or not 1024 <= port <= 65535:
                raise ValueError('unprivileged port required')
        if (config.listener, config.device_port) == (config.control, config.control_port):
            raise ValueError('distinct listeners required')
        if config.api_hostname is None:
            public_targets(config.destinations)
        elif config.api_hostname != API_HOSTNAME or config.destinations != ():
            raise ValueError('invalid dynamic destination scope')
        if (not isinstance(device_mac, str)
                or not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', device_mac)):
            raise ValueError('exact Ethernet MAC required')
        device_mac = device_mac.lower()
        if int(device_mac[:2], 16) & 1 or device_mac == '00:00:00:00:00:00':
            raise ValueError('nonzero unicast Ethernet MAC required')
        self.device_mac = device_mac
        super().__init__(config, apply=apply)

    def _scope_rules(self):
        c, t = self.config, self.table
        peer = f'iifname "{c.interface}" ether saddr {self.device_mac} ip saddr {c.device}'
        listener = f'ip daddr {c.listener} tcp dport {c.device_port}'
        return (
            f'add rule ip {t} preroute {peer} ip daddr @active_targets tcp dport 80 '
            f'dnat to {c.listener}:{c.device_port}\n'
            f'add chain ip {t} listener_guard {{ type filter hook input priority 0; policy accept; }}\n'
            f'add rule ip {t} listener_guard {listener} {peer} ct status dnat '
            f'ct original proto-dst 80 ct original ip daddr @active_targets accept\n'
            f'add rule ip {t} listener_guard {listener} drop\n'
        )
