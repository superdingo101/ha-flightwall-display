"""Persistent mode regression tests (no real gateway changes)."""
import asyncio
import json
import os
from pathlib import Path
import signal
import socket
import tempfile
import stat
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import aiohttp

from flightwall_bridge.__main__ import parse_args, run as bridge_run
from flightwall_bridge.server import Enrollment
from routing import lease, service

IDENT = '0123456789abcdef' * 2
TABLE = 'flightwall_lab_' + IDENT[:16]
MARKER = 'owner_' + IDENT[16:]
ADDRESS = '93.184.216.34'


def config():
    return lease.Settings('fwlab0', '10.42.0.100', '10.42.0.1', 18080, (),
                          '10.42.0.1', 18081, str(uuid4()), '/unused', 'a' * 43,
                          lease.API_HOSTNAME)


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        self.tables = []
        self.markers = []
        self.batches = []

    def query(self, *args):
        if args == ('list', 'tables'):
            return [{'table': t} for t in self.tables]
        self.assertEqual(args, ('list', 'table', 'ip', TABLE))
        return [{'chain': c} for c in self.markers]

    def apply(self, batch):
        self.batches.append(batch)
        if batch.startswith('delete table'):
            self.tables = [t for t in self.tables if t['name'] != TABLE]
            self.markers = []
        elif batch.startswith('create table'):
            self.tables.append({'family': 'ip', 'name': TABLE})
            self.markers.append({'family': 'ip', 'table': TABLE, 'name': MARKER})

    def route(self):
        return service.OwnedLease(config(), Path('/unused'), query=self.query,
                                 apply=self.apply, identity=lambda _: IDENT)

    def test_restart_reclaims_only_recorded_marked_table(self):
        self.tables = [{'family': 'inet', 'name': 'unrelated'}]
        first = self.route()
        first.start()
        self.assertIn(f'add chain ip {TABLE} {MARKER}\n', self.batches[0])
        first.renew(5000, destinations=(ADDRESS,))
        # Simulate hard kill: no close. A second controller under the kernel
        # guard reclaims only this exact table then starts with an empty set.
        second = self.route()
        second.start()
        self.assertEqual(self.batches[-2], f'delete table ip {TABLE}\n')
        self.assertNotIn('add element', self.batches[-1])
        second.close()
        second.close()
        self.assertEqual(self.tables, [{'family': 'inet', 'name': 'unrelated'}])

    def test_foreign_table_never_deleted(self):
        for tables, markers in (
            ([{'family': 'ip', 'name': TABLE}], []),
            ([{'family': 'ip', 'name': TABLE}], [{'family': 'ip', 'table': TABLE, 'name': 'wrong'}]),
            ([{'family': 'inet', 'name': TABLE}], []),
            ([{'family': 'ip', 'name': TABLE}, {'family': 'ip', 'name': 'flightwall_lab_other'}], []),
            ([{'family': 'ip', 'name': TABLE}], [{'family': 'ip', 'table': TABLE, 'name': MARKER,
                                                  'hook': 'prerouting'}]),
        ):
            with self.subTest(tables=tables, markers=markers):
                self.tables, self.markers = tables, markers
                route = self.route()
                with self.assertRaises(ValueError):
                    route.start()
                route.close()
                self.assertFalse(self.batches)

    def test_close_refuses_replaced_table(self):
        route = self.route()
        route.start()
        self.markers = []
        with self.assertRaises(ValueError):
            route.close()
        self.assertEqual(len(self.batches), 1)

    def test_failed_nft_create_leaves_no_cleanup_guess(self):
        route = self.route()
        route.apply = Mock(side_effect=OSError())
        with self.assertRaises(OSError):
            route.start()
        route.close()
        route.apply.assert_called_once()


class IdentityTests(unittest.TestCase):
    def test_create_persist_and_reject_corrupt_or_linked_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=0)
            with patch.object(Path, 'lstat', return_value=info):
                ident = service.owner_identity(path)
                self.assertRegex(ident, r'^[0-9a-f]{32}$')
                self.assertEqual(service.owner_identity(path), ident)
                record = path / service.IDENTITY
                self.assertEqual(record.stat().st_mode & 0o777, 0o600)
                record.write_text('incomplete')
                with self.assertRaises(ValueError):
                    service.owner_identity(path)
                self.assertEqual(record.read_text(), 'incomplete')
                record.unlink()
                record.symlink_to('/nonexistent')
                with self.assertRaises(OSError):
                    service.owner_identity(path)

    def test_reject_broad_state_directory_before_creating_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
            with patch.object(Path, 'lstat', return_value=info):
                with self.assertRaises(ValueError):
                    service.owner_identity(path)
                self.assertFalse((path / service.IDENTITY).exists())


class LifecycleTests(unittest.TestCase):
    def test_cli_explicit_service_mode_preserves_finite_default(self):
        self.assertEqual(parse_args(['--config', '/unused']).duration, 180)
        self.assertFalse(parse_args(['--config', '/unused']).service)
        self.assertTrue(parse_args(['--config', '/unused', '--service']).service)
        with self.assertRaises(SystemExit):
            parse_args(['--config', '/unused', '--service', '--duration', '30'])

    def test_routing_service_preserves_unbounded_mode_and_accepts_trial_duration(self):
        from contextlib import nullcontext
        args = ['--config', '/unused', '--state-dir', '/unused']
        with patch.object(service.os, 'geteuid', return_value=0), \
                patch.object(service.lease.Settings, 'load', return_value=config()), \
                patch.object(service.Path, 'lstat', return_value=SimpleNamespace(
                    st_mode=stat.S_IFREG | 0o444, st_uid=0, st_size=100)), \
                patch.object(service.signal, 'signal'), patch.object(lease, 'verify_ingress'), \
                patch.object(lease, 'gateway_guard', side_effect=nullcontext), \
                patch.object(lease, 'StatusClient') as client, \
                patch.object(lease, 'run') as run:
            self.assertEqual(service.main(args), 0)
            self.assertIsNone(run.call_args.args[1])
            self.assertIs(run.call_args.kwargs['client'], client.return_value)
            self.assertEqual(service.main(args + ['--duration', '600']), 0)
            self.assertEqual(run.call_args.args[1], 600)
            with self.assertRaises(SystemExit):
                service.main(args + ['--duration', '1801'])

    def test_unbounded_loop_still_uses_finite_leases_and_stops(self):
        tick = [0.]
        route, client = Mock(), Mock()
        client.read.return_value = 5000
        run_count = 720
        lease.run(config(), None, route=route, client=client,
                  resolve=lambda _: (ADDRESS,), clock=lambda: tick[0],
                  sleep=lambda seconds: tick.__setitem__(0, tick[0] + seconds),
                  stopped=lambda: client.read.call_count >= run_count)
        self.assertEqual(client.read.call_count, run_count)
        self.assertTrue(all(0 <= call.args[0] <= 5000 for call in route.renew.call_args_list))
        self.assertEqual(route.renew.call_args.args, (0,))
        route.close.assert_called_once()

    @patch('routing.lease.socket.socket')
    def test_gateway_guard_binds_shared_abstract_address(self, sock_factory):
        sock = sock_factory.return_value.__enter__.return_value
        with lease.gateway_guard():
            sock.bind.assert_called_once_with(lease.GATEWAY_LOCK)
        sock_factory.return_value.__exit__.assert_called_once()


class BridgeServiceTests(unittest.IsolatedAsyncioTestCase):
    async def test_service_waits_for_signal_and_starts_idle(self):
        with socket.socket() as c, socket.socket() as d:
            c.bind(('127.0.0.1', 0))
            d.bind(('127.0.0.1', 0))
            cp, dp = c.getsockname()[1], d.getsockname()[1]
        token = 'a' * 43
        enrollment = Enrollment(str(uuid4()), 'Service test', '127.0.0.1', token)
        loop = asyncio.get_running_loop()
        # Capture the installed stop callback instead of delivering a signal
        # to the test runner. The same callback is used in the real process.
        real = loop.add_signal_handler
        handlers = {}
        def capture(sig, cb):
            handlers[sig] = cb
            real(sig, cb)
        with patch.object(loop, 'add_signal_handler', side_effect=capture):
            task = asyncio.create_task(bridge_run(
                (enrollment, '127.0.0.1', cp, '127.0.0.1', dp, None), None))
            try:
                async with aiohttp.ClientSession() as client:
                    for _ in range(100):
                        try:
                            async with client.get(f'http://127.0.0.1:{cp}/v1/displays/{enrollment.display_id}',
                                                  headers={'Authorization': 'Bearer ' + token}) as response:
                                self.assertEqual(response.status, 200)
                                self.assertEqual((await response.json())['desired_state'], 'idle')
                                break
                        except aiohttp.ClientConnectionError:
                            await asyncio.sleep(.01)
                    else:
                        self.fail('service listener not ready')
                    self.assertFalse(task.done())
                    handlers[signal.SIGTERM]()
                    await asyncio.wait_for(task, 3)
            finally:
                if not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)


class ComposeGatewayTests(unittest.TestCase):
    def test_requires_direct_ingress_and_separate_lan(self):
        from dataclasses import replace
        cfg = replace(config(), control='192.168.0.231')
        addresses = [
            {'ifname': 'fwlab0', 'flags': ['UP'],
             'addr_info': [{'local': cfg.listener, 'prefixlen': 24}]},
            {'ifname': 'eth0', 'flags': ['UP'],
             'addr_info': [{'local': cfg.control, 'prefixlen': 24}]},
        ]
        def do_check(rows, routes):
            with patch.object(service.subprocess, 'run', side_effect=[
                    SimpleNamespace(stdout=json.dumps(rows).encode()),
                    SimpleNamespace(stdout=json.dumps(routes).encode())]):
                service.verify_gateway(cfg)
        do_check(addresses, [{'dev': 'fwlab0'}])
        for rows, routes in (
            (addresses[:1], [{'dev': 'fwlab0'}]),
            (addresses, [{'dev': 'eth0'}]),
            (addresses, [{'dev': 'fwlab0', 'gateway': '10.42.0.254'}]),
            ([dict(addresses[0], flags=[]), addresses[1]], [{'dev': 'fwlab0'}]),
        ):
            with self.subTest(rows=rows, routes=routes), self.assertRaises(ValueError):
                do_check(rows, routes)
