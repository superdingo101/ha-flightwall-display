"""No privileged changes; the separate namespace harness checks kernel semantics."""
from dataclasses import replace
import unittest
from unittest.mock import Mock

from routing.lease import API_HOSTNAME, Settings
from lab.shared_ingress import SharedIngressLabLease


def settings():
    return Settings('fwlan0', '10.42.0.100', '10.42.0.1', 18080,
                    ('93.184.216.34',), '10.42.0.1', 18081, 'unused', '/unused', 'unused')


class SharedIngressLabTests(unittest.TestCase):
    def test_exact_scope_atomic_guard_and_bounded_lifecycle(self):
        apply = Mock()
        route = SharedIngressLabLease(settings(), '02:00:00:00:00:AA', apply=apply)
        route.start()
        t = route.table
        peer = 'iifname "fwlan0" ether saddr 02:00:00:00:00:aa ip saddr 10.42.0.100'
        listener = 'ip daddr 10.42.0.1 tcp dport 18080'
        self.assertEqual(apply.call_args.args[0], (
            f'create table ip {t}\n'
            f'add set ip {t} active_targets {{ type ipv4_addr; flags timeout; }}\n'
            f'add chain ip {t} preroute {{ type nat hook prerouting priority -101; policy accept; }}\n'
            f'add rule ip {t} preroute {peer} ip daddr @active_targets tcp dport 80 '
            f'dnat to 10.42.0.1:18080\n'
            f'add chain ip {t} listener_guard {{ type filter hook input priority 0; policy accept; }}\n'
            f'add rule ip {t} listener_guard {listener} {peer} ct status dnat '
            f'ct original proto-dst 80 ct original ip daddr @active_targets accept\n'
            f'add rule ip {t} listener_guard {listener} drop\n'))
        route.renew(1000)
        self.assertEqual(apply.call_args.args[0], f'flush set ip {t} active_targets\n'
                         f'add element ip {t} active_targets {{ 93.184.216.34 timeout 1000ms }}\n')
        route.renew(0)
        self.assertEqual(apply.call_args.args[0], f'flush set ip {t} active_targets\n')
        route.close()
        self.assertEqual(apply.call_args.args[0], f'delete table ip {t}\n')

    def test_invalid_scope_rejected_before_backend_calls(self):
        apply = Mock()
        for mac in (None, '', '*', '02:00:00:00:00:01 drop', 'ff:ff:ff:ff:ff:ff',
                    '01:00:00:00:00:01', '00:00:00:00:00:00', '02:00:00:00:00'):
            with self.subTest(mac=mac), self.assertRaises(ValueError):
                SharedIngressLabLease(settings(), mac, apply=apply)
        for changes in ({'interface': 'lo'}, {'interface': 'x"; delete'},
                        {'device': '10.42.0.1'}, {'device': '8.8.8.8'},
                        {'listener': '10.42.0.1/24'}, {'device_port': True},
                        {'device_port': 18081}, {'control_port': 80},
                        {'destinations': ('10.42.0.2',)}, {'api_hostname': 'other'},
                        {'api_hostname': API_HOSTNAME}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                SharedIngressLabLease(replace(settings(), **changes), '02:00:00:00:00:01', apply=apply)
        apply.assert_not_called()

    def test_dynamic_clear_and_failed_create(self):
        config = replace(settings(), destinations=(), api_hostname=API_HOSTNAME)
        apply = Mock()
        route = SharedIngressLabLease(config, '02:00:00:00:00:01', apply=apply)
        route.start()
        route.renew(5000, destinations=('93.184.216.34', '93.184.216.35'))
        route.renew(0, destinations=())
        self.assertEqual(apply.call_args.args[0], f'flush set ip {route.table} active_targets\n')
        route.close()
        apply = Mock(side_effect=OSError())
        route = SharedIngressLabLease(config, '02:00:00:00:00:01', apply=apply)
        with self.assertRaises(OSError):
            route.start()
        route.close()
        apply.assert_called_once()
