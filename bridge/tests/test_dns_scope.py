"""Deterministic gateway DNS lab tests; no DNS, vendor or live firewall access."""
import dataclasses
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from routing.lease import API_HOSTNAME, DnsScope, NftLease, Settings, resolve_targets, run

A = '93.184.216.34'
B = '93.184.216.35'
C = '93.184.216.36'


def config():
    return Settings('fwlab0', '10.42.0.100', '10.42.0.1', 18080, (),
                    '10.42.0.1', 18081, str(uuid4()), '/unused', 'a' * 43,
                    API_HOSTNAME)


class ResolverTests(unittest.TestCase):
    @patch('routing.lease.subprocess.run')
    def test_deduplicate_sort_and_bound_lookup(self, proc):
        proc.return_value.stdout = (f'{B} STREAM {API_HOSTNAME}\n{A} STREAM {API_HOSTNAME}\n'
                                    f'{B} DGRAM\n{B} RAW\n').encode()
        self.assertEqual(resolve_targets(API_HOSTNAME), (A, B))
        proc.assert_called_once_with(['/usr/bin/getent', 'ahostsv4', API_HOSTNAME],
                                     check=True, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, timeout=2)

    @patch('routing.lease.subprocess.run')
    def test_other_hostname_never_resolved(self, proc):
        for hostname in ('example.com', API_HOSTNAME.upper(), API_HOSTNAME + '.', None):
            with self.subTest(hostname=hostname), self.assertRaises(ValueError):
                resolve_targets(hostname)
        proc.assert_not_called()

    @patch('routing.lease.subprocess.run')
    def test_reject_entire_invalid_answer(self, proc):
        invalid = [b'', b'x' * 4097, b'\xff', b'bad STREAM', b'93.184.216.34',
                   b'93.184.216.34 INVALID', b'93.184.216.34 STREAM one two',
                   b'192.168.1.1 STREAM', b'127.0.0.1 STREAM', b'224.0.0.1 STREAM',
                   b'240.0.0.1 STREAM', b'100.64.0.1 STREAM', b'::1 STREAM',
                   b'93.184.216.34 STREAM\n10.0.0.1 RAW',
                   b''.join(f'93.184.216.{i} STREAM\n'.encode() for i in range(34, 43))]
        for output in invalid:
            with self.subTest(output=output[:80]), self.assertRaises(ValueError):
                proc.return_value.stdout = output
                resolve_targets(API_HOSTNAME)

    @patch('routing.lease.subprocess.run')
    def test_resolver_failure(self, proc):
        for error in (subprocess.TimeoutExpired('getent', 2),
                      subprocess.CalledProcessError(2, 'getent'), OSError()):
            proc.side_effect = error
            with self.assertRaises(type(error)):
                resolve_targets(API_HOSTNAME)


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.tick = 0.0
        self.clock = lambda: self.tick
        self.resolve = Mock(side_effect=[(A, B), (B, C), OSError(), (A,)])
        self.scope = DnsScope(API_HOSTNAME, clock=self.clock, resolve=self.resolve)

    def test_refresh_change_failure_and_recovery(self):
        self.assertEqual(self.scope.current(), ((A, B), 15))
        self.tick = 9.9
        self.assertEqual(self.scope.current(), ((A, B), 15))
        self.assertEqual(self.resolve.call_count, 1)
        self.tick = 10
        self.assertEqual(self.scope.current(), ((B, C), 25))
        self.tick = 20
        self.assertEqual(self.scope.current(), ((), 0))
        self.tick = 24.9
        self.assertEqual(self.scope.current(), ((), 0))
        self.assertEqual(self.resolve.call_count, 3)
        self.tick = 25
        self.assertEqual(self.scope.current(), ((A,), 40))

    def test_slow_success_and_invalid_results_are_not_accepted(self):
        def slow(_):
            self.tick += 2.1
            return (A,)
        for answer in (slow, lambda _: (A, '10.0.0.1'), lambda _: [],
                       lambda _: (A, A), lambda _: (100,)):
            scope = DnsScope(API_HOSTNAME, clock=self.clock, resolve=answer)
            self.assertEqual(scope.current(), ((), 0))
            self.assertEqual(scope.addresses, ())

    def test_failure_categories_are_sanitized_and_fail_open(self):
        failures = (
            (subprocess.TimeoutExpired('private-command', 2), 'timeout'),
            (subprocess.CalledProcessError(2, 'private-command', output='private-output'), 'lookup failed'),
            (ValueError('private-result'), 'invalid result'),
            (OSError('private-path'), 'resolver unavailable'),
        )
        for error, category in failures:
            with self.subTest(category=category):
                def fail(_):
                    raise error
                scope = DnsScope(API_HOSTNAME, clock=self.clock, resolve=fail)
                output = StringIO()
                with redirect_stdout(output):
                    self.assertEqual(scope.current(), ((), 0))
                logged = output.getvalue()
                self.assertIn('API hostname scope unavailable; normal routing', logged)
                self.assertIn('API hostname lookup failure category: ' + category, logged)
                self.assertNotIn('private-', logged)

    def test_run_atomic_changes_idle_and_outage(self):
        route = Mock()
        client = Mock(return_value=None)
        client.read.side_effect = lambda: 0 if 4 <= self.tick < 8 else 5000
        run(config(), 27, client=client, route=route, resolve=self.resolve,
            clock=self.clock, sleep=lambda s: setattr(self, 'tick', self.tick + s))
        renewals = route.renew.call_args_list
        self.assertEqual(len(renewals), 27)
        for t, renewal in enumerate(renewals):
            amount = renewal.args[0]
            expected = () if 4 <= t < 8 or 20 <= t < 25 else (
                (A, B) if t < 10 else (B, C) if t < 20 else (A,))
            self.assertEqual(renewal.kwargs['destinations'], expected, t)
            self.assertEqual(bool(amount), bool(expected), t)
            self.assertLessEqual(amount, 5000)
        route.start.assert_called_once()
        route.close.assert_called_once()
        self.assertEqual(client.read.call_count, 22)

    def test_scope_lifetime_subtracts_nft_deadline(self):
        route, client = Mock(), Mock()
        # Scheduling jumps close to the next refresh; the DNS lease must
        # expire by its deadline even if nft takes two seconds to apply.
        client.read.side_effect = [5000, 5000]
        cfg = config()
        with patch('routing.lease.DNS_REFRESH_SECONDS', 14):
            run(cfg, 20, route=route, client=client, resolve=lambda _: (A,),
                clock=self.clock,
                sleep=lambda _: setattr(self, 'tick', 12 if self.tick == 0 else 20))
        self.assertEqual([(c.args[0], c.kwargs['destinations']) for c in route.renew.call_args_list],
                         [(5000, (A,)), (1000, (A,))])

    def test_status_outage_and_shutdown_do_not_install_targets(self):
        route, client = Mock(), Mock()
        client.read.side_effect = [OSError(), 5000]
        run(config(), 2, route=route, client=client, resolve=lambda _: (A,),
            clock=self.clock, sleep=lambda s: setattr(self, 'tick', self.tick + s),
            stopped=lambda: client.read.call_count >= 2)
        self.assertEqual([(c.args[0], c.kwargs['destinations']) for c in route.renew.call_args_list],
                         [(0, ()), (0, ())])


class DynamicSettingsTests(unittest.TestCase):
    def test_config_requires_one_authorization_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'config'
            token = Path(tmp) / 'token'
            token.write_text('a' * 43)
            token.chmod(0o600)
            cfg = dataclasses.asdict(config())
            del cfg['token']
            del cfg['destinations']
            cfg['token_file'] = str(token)
            path.touch(mode=0o600)
            path.write_text(json.dumps(cfg))
            loaded = Settings.load(path)
            self.assertEqual(loaded.api_hostname, API_HOSTNAME)
            self.assertEqual(loaded.destinations, ())
            for changes in (dict(destinations=[A]), dict(api_hostname=None),
                            dict(api_hostname='example.com'), dict(api_hostname=123)):
                path.write_text(json.dumps({**cfg, **changes}))
                with self.assertRaises(ValueError):
                    Settings.load(path)
            del cfg['api_hostname']
            path.write_text(json.dumps(cfg))
            with self.assertRaises(ValueError):
                Settings.load(path)
            path.write_text(json.dumps({**cfg, 'destinations': [A]}))
            loaded = Settings.load(path)
            self.assertIsNone(loaded.api_hostname)
            self.assertEqual(loaded.destinations, (A,))

    def test_dynamic_nft_replaces_scope_and_rejects_unvalidated_addresses(self):
        apply = Mock()
        route = NftLease(config(), apply=apply)
        route.start()
        route.renew(5000, destinations=(A, B))
        self.assertIn(f'{A} timeout 5000ms, {B} timeout 5000ms', apply.call_args.args[0])
        route.renew(1000, destinations=(B, C))
        self.assertEqual(apply.call_args.args[0],
                         f'flush set ip {route.table} active_targets\n'
                         f'add element ip {route.table} active_targets {{ {B} timeout 1000ms, {C} timeout 1000ms }}\n')
        for bad in (None, [], [A, '10.0.0.1'], [A, A], [A + '; delete']):
            with self.assertRaises(ValueError):
                route.renew(5000, destinations=bad)
        self.assertEqual(apply.call_count, 3)
        route.renew(0, destinations=())
        self.assertEqual(apply.call_args.args[0], f'flush set ip {route.table} active_targets\n')
        route.close()

    def test_static_nft_does_not_accept_a_runtime_override(self):
        route = NftLease(dataclasses.replace(config(), api_hostname=None, destinations=(A,)), apply=Mock())
        route.start()
        with self.assertRaises(ValueError):
            route.renew(5000, destinations=(B,))
        route.close()
