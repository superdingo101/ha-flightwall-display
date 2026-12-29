"""Lifecycle tests: synthetic Docker/systemd metadata, no real device access."""
from contextlib import ExitStack, contextmanager, nullcontext
import errno
import io
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch, Mock

import companion as c
import certificates as certs
import stage


TAG = 'v0.1.0-rc.1'
REV = 'a' * 40
DIGESTS = {'bridge': 'sha256:' + 'b' * 64, 'routing': 'sha256:' + 'c' * 64}
IMAGES = {'bridge': 'sha256:' + 'd' * 64, 'routing': 'sha256:' + 'e' * 64}
CIDS = {'bridge': '1' * 64, 'routing': '2' * 64}
ENTRY = {'nonce': 'f' * 32, 'tag': TAG, 'images': IMAGES, 'seconds': 600}


def encoded(value):
    return json.dumps(value).encode()


class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        # The CLI deliberately sets a private process umask. Unlike a real
        # standalone invocation, this test calls main in the test runner.
        original_umask = os.umask(0o077)
        os.umask(original_umask)
        self.addCleanup(os.umask, original_umask)
        self.base = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.root = self.base / 'root'
        self.root.mkdir(mode=0o700)
        (self.root / 'state').mkdir(mode=0o700)
        self.state = self.base / 'lifecycle'
        self.state.mkdir(mode=0o700)
        for obj, key, val in [(c, 'ROOT', self.root), (c, 'STATE', self.state),
                              (certs, 'ROOT_UID', os.getuid()),
                              (c.installer, 'ROOT_UID', os.getuid())]:
            self.stack.enter_context(patch.object(obj, key, val))
        self.stack.enter_context(patch.object(certs, 'safe_path'))
        self.stack.enter_context(patch.object(certs, 'certificate_guard', side_effect=nullcontext))
        self.stack.enter_context(patch.object(certs, 'maintenance_guard', side_effect=nullcontext))
        self.source = Path(c.__file__).parent

    def container(self, service):
        paths = [('bridge', '/config', False)] if service == 'bridge' else [
            ('routing', '/config', False), ('state', '/state', True)]
        return {'Id': CIDS[service], 'Image': IMAGES[service],
                'Config': {'Image': c.image_ref(service, TAG), 
                           'Cmd': ['--config', '/config/routing.json', '--state-dir', '/state',
                                   '--duration', str(ENTRY['seconds'])] if service == 'routing' else [],
                           'Labels': {
                    'com.docker.compose.project': c.PROJECT,
                    'com.docker.compose.service': service,
                    'com.docker.compose.project.working_dir': str(self.root),
                    'com.docker.compose.project.config_files': str(self.root / 'compose.yaml'),
                    'com.docker.compose.oneoff': 'False'}},
                'HostConfig': {'NetworkMode': 'host', 'RestartPolicy': {'Name': 'no'}},
                'State': {'Running': True},
                'Mounts': [{'Type': 'bind', 'Source': str(self.root / name),
                            'Destination': target, 'RW': rw} for name, target, rw in paths]}

    def member_mock(self, containers):
        def call(*args, **kwargs):
            if args[0] == 'ps':
                return ('\n'.join(m['Id'] for m in containers) + ('\n' if containers else '')).encode()
            if args[0] == 'inspect':
                return encoded([next(m for m in containers if m['Id'] == args[-1])])
            if args[0] == 'stop':
                next(m for m in containers if m['Id'] == args[-1])['State']['Running'] = False
                return b''
            if args[0] == 'rm':
                containers[:] = [m for m in containers if m['Id'] != args[-1]]
                return b''
            self.fail(str(args))
        return self.stack.enter_context(patch.object(c, 'docker', side_effect=call))

    def test_scoped_project_only_and_exact_removal(self):
        containers = [self.container(s) for s in c.SERVICES]
        docker = self.member_mock(containers)
        self.assertEqual(set(c.members(ENTRY, starting=True)), set(c.SERVICES))
        c.remove_member(ENTRY, 'routing')
        self.assertEqual([m['Id'] for m in containers], [CIDS['bridge']])
        self.assertIn(('rm', CIDS['routing']), [call.args for call in docker.call_args_list])
        self.assertNotIn(('rm', CIDS['bridge']), [call.args for call in docker.call_args_list])

    def test_unknown_project_members_never_stopped(self):
        for change in ('image', 'mount', 'working_dir', 'oneoff', 'service', 'restart', 'duration'):
            with self.subTest(change=change), patch.object(c, 'docker') as docker:
                info = self.container('routing')
                if change == 'image':
                    info['Image'] = IMAGES['bridge']
                elif change == 'mount':
                    info['Mounts'][0]['Source'] = '/unrelated'
                elif change == 'working_dir':
                    info['Config']['Labels']['com.docker.compose.project.working_dir'] = '/other'
                elif change == 'oneoff':
                    info['Config']['Labels']['com.docker.compose.oneoff'] = 'True'
                elif change == 'duration':
                    info['Config']['Cmd'] = ['--config', '/config/routing.json']
                elif change == 'restart':
                    info['HostConfig']['RestartPolicy']['Name'] = 'always'
                else:
                    info['Config']['Labels']['com.docker.compose.service'] = 'unrelated'
                docker.side_effect = [CIDS['routing'].encode(), encoded([info])]
                with self.assertRaises(ValueError):
                    c.members(ENTRY, starting=True)
                self.assertEqual(docker.call_count, 2)

    def test_exact_image_revision_manifest_and_architecture(self):
        def image(service):
            return {'Os': 'linux', 'Architecture': 'arm64', 'Id': IMAGES[service],
                    'RepoDigests': [c.PREFIX + service + '@' + DIGESTS[service]],
                    'Config': {'Labels': {'org.opencontainers.image.revision': REV}}}
        with patch.object(c.platform, 'machine', return_value='aarch64'), patch.object(c, 'docker') as docker:
            docker.side_effect = [encoded([image(s)]) for s in c.SERVICES]
            self.assertEqual(c.inspect_images(TAG, REV, DIGESTS), IMAGES)
            for field in ('Architecture', 'RepoDigests', 'Config', 'Os'):
                with self.subTest(field=field):
                    wrong = image('bridge')
                    wrong[field] = ({'Labels': {'org.opencontainers.image.revision': 'x'}}
                                    if field == 'Config' else ['wrong'] if field == 'RepoDigests' else 'wrong')
                    docker.side_effect = [encoded([wrong])]
                    with self.assertRaises(ValueError):
                        c.inspect_images(TAG, REV, DIGESTS)

    def test_marker_is_private_and_stale_nonce_is_noop(self):
        stage.write_json(c.marker_path(), ENTRY, 0o600)
        self.assertEqual(c.read_marker(), ENTRY)
        with patch.object(c, 'clean_environment'), patch.object(c.os, 'geteuid', return_value=0), \
                patch.object(c, 'cleanup') as clean, patch('sys.stdout', new=io.StringIO()):
            self.assertEqual(c.main(['rollback', '--nonce', '0' * 32]), 0)
            clean.assert_not_called()
            self.assertEqual(c.main(['rollback', '--nonce', ENTRY['nonce']]), 0)
            clean.assert_called_once_with(ENTRY, c.installer.TOOLS)
        c.marker_path().chmod(0o644)
        with self.assertRaises(ValueError):
            c.read_marker()

    def test_nft_removes_only_matching_marker(self):
        stage.write(self.root / 'state/owner-id', b'a' * 32, 0o600)
        table = 'flightwall_lab_' + 'a' * 16
        tables = {'nftables': [{'table': {'family': 'ip', 'name': table}},
                               {'table': {'family': 'ip', 'name': 'unrelated'}}]}
        proof = {'nftables': [{'chain': {'family': 'ip', 'table': table, 'name': 'owner_' + 'a' * 16}},
                              {'set': {'name': 'active_targets', 'elem': []}}]}
        for marker in (False, True):
            with self.subTest(marker=marker), patch.object(stage, 'command') as cmd:
                cmd.side_effect = [encoded(tables), encoded(proof if marker else {'nftables': []}),
                                   b'', encoded({'nftables': [tables['nftables'][1]]})]
                if marker:
                    self.assertTrue(c.owned_table(remove=True))
                    self.assertEqual(cmd.call_args_list[2].args, ('/usr/sbin/nft', 'delete', 'table', 'ip', table))
                else:
                    with self.assertRaises(ValueError):
                        c.owned_table(remove=True)
                    self.assertEqual(cmd.call_count, 2)

    def test_idle_rejects_active_lease(self):
        stage.write(self.root / 'state/owner-id', b'a' * 32, 0o600)
        table = 'flightwall_lab_' + 'a' * 16
        with patch.object(stage, 'command') as cmd:
            cmd.side_effect = [encoded({'nftables': [{'table': {'family': 'ip', 'name': table}}]}),
                               encoded({'nftables': [
                                   {'chain': {'family': 'ip', 'table': table, 'name': 'owner_' + 'a' * 16}},
                                   {'set': {'name': 'active_targets', 'elem': ['192.0.2.1']}}]})]
            with self.assertRaises(ValueError):
                c.owned_table(idle=True)

    def setup_trial(self):
        args = SimpleNamespace(seconds=600, revision=REV, bridge_digest=DIGESTS['bridge'],
                               routing_digest=DIGESTS['routing'])
        data = {'.env': f'FLIGHTWALL_VERSION={TAG}\nFLIGHTWALL_ROOT={self.root}\n'.encode(),
                'compose.yaml': (self.source / 'compose.yaml').read_bytes()}
        actions = Mock()
        for obj, name, mock in [
            (c, 'check_docker', Mock()),
            (certs, 'read_snapshot', Mock(return_value=(data, {}))),
            (certs, 'verify_pki', Mock()), (certs, 'valid_for', Mock(return_value=True)),
            (certs, 'offline_preflight', Mock()), (certs, 'no_container_mounts', Mock()),
            (c.installer, 'prepare', actions.prepare),
            (c, 'owned_units', actions.units), (c, 'arm', actions.arm),
            (c, 'compose', actions.compose), (c, 'wait_ready', actions.ready),
            (c, 'systemctl', actions.systemctl), (c, 'inspect_images', Mock(return_value=IMAGES)),
            (c, 'members', Mock(return_value={s: dict(self.container(s), State={'Running': False})
                                             for s in c.SERVICES})),
        ]:
            self.stack.enter_context(patch.object(obj, name, mock))
        return args, actions

    def test_rollback_precedes_create_start_and_timer_start(self):
        args, actions = self.setup_trial()
        with patch('sys.stdout', new=io.StringIO()):
            c.trial(self.source, args)
        calls = [call[0] for call in actions.mock_calls]
        self.assertEqual(calls, ['compose', 'prepare', 'units', 'arm', 'compose', 'compose',
                                 'ready', 'units', 'systemctl', 'systemctl', 'systemctl'])
        self.assertEqual(actions.compose.call_args_list[0].args, ('pull',))
        self.assertEqual(actions.compose.call_args_list[1].args, ('create', '--pull', 'never', '--no-build'))
        self.assertEqual(actions.compose.call_args_list[2].args, ('start',))
        self.assertEqual(actions.systemctl.call_args_list[0].args, ('start', c.installer.TIMER))
        self.assertTrue(c.read_marker())

    def test_arm_failure_prevents_creation_and_start(self):
        args, actions = self.setup_trial()
        actions.arm.side_effect = ValueError('timer unavailable')
        with patch('sys.stdout', new=io.StringIO()), self.assertRaises(ValueError):
            c.trial(self.source, args)
        self.assertEqual(actions.compose.call_count, 1)
        actions.ready.assert_not_called()
        self.assertIsNotNone(c.read_marker())

    def test_digest_failure_precedes_host_install_and_rollback(self):
        args, actions = self.setup_trial()
        c.inspect_images.side_effect = ValueError('digest differs')
        with patch('sys.stdout', new=io.StringIO()), self.assertRaises(ValueError):
            c.trial(self.source, args)
        actions.prepare.assert_not_called()
        actions.arm.assert_not_called()
        self.assertIsNone(c.read_marker())

    def test_cleanup_order_and_no_credential_deletion(self):
        stage.write_json(c.marker_path(), ENTRY, 0o600)
        credential = self.root / 'credential'
        credential.write_bytes(b'unchanged')
        actions = Mock()
        actions.members.return_value = {}
        actions.table.return_value = False
        actions.props.return_value = {'ActiveState': 'inactive'}
        with patch.object(c, 'remove_member', actions.remove), patch.object(c, 'owned_table', actions.table), \
                patch.object(c, 'owned_units', actions.units), patch.object(c, 'systemctl', actions.systemctl), \
                patch.object(c, 'unit_properties', actions.props), patch.object(c, 'members', actions.members), \
                patch.object(certs, 'no_container_mounts', actions.mounts), patch('sys.stdout', new=io.StringIO()):
            c.cleanup(ENTRY, self.source)
        self.assertEqual(actions.remove.call_args_list[0].args, (ENTRY, 'routing'))
        self.assertEqual(actions.remove.call_args_list[1].args, (ENTRY, 'bridge'))
        self.assertLess([call[0] for call in actions.mock_calls].index('table'),
                        [call[0] for call in actions.mock_calls].index('systemctl'))
        self.assertFalse(c.marker_path().exists())
        self.assertEqual(credential.read_bytes(), b'unchanged')

    def test_cleanup_waits_for_manual_certificate_transaction_before_stopping_bridge(self):
        stage.write_json(c.marker_path(), ENTRY, 0o600)
        actions = Mock()
        actions.members.return_value = {}
        actions.table.return_value = False
        actions.props.return_value = {'ActiveState': 'inactive'}
        guard = Mock(side_effect=[OSError(errno.EADDRINUSE, 'busy'), nullcontext(), nullcontext()])
        with patch.object(certs, 'certificate_guard', guard), patch.object(c.time, 'sleep') as sleep, \
                patch.object(c, 'remove_member', actions.remove), patch.object(c, 'owned_table', actions.table), \
                patch.object(c, 'owned_units', actions.units), patch.object(c, 'systemctl', actions.systemctl), \
                patch.object(c, 'unit_properties', actions.props), patch.object(c, 'members', actions.members), \
                patch.object(certs, 'no_container_mounts', actions.mounts), patch('sys.stdout', new=io.StringIO()):
            def check_sleep(_):
                # Routing stopped, but bridge must still be running.
                actions.remove.assert_called_once_with(ENTRY, 'routing')
            sleep.side_effect = check_sleep
            c.cleanup(ENTRY, self.source)
        sleep.assert_called_once()
        self.assertEqual([item.args[1] for item in actions.remove.call_args_list], ['routing', 'bridge'])
        self.assertFalse(c.marker_path().exists())

    def test_busy_certificate_transaction_timeout_retains_bridge_and_receipt(self):
        stage.write_json(c.marker_path(), ENTRY, 0o600)
        with patch.object(certs, 'certificate_guard', side_effect=OSError(errno.EADDRINUSE, 'busy')), \
                patch.object(c.time, 'monotonic', side_effect=[0, 321]), \
                patch.object(c, 'remove_member') as remove, patch.object(c, 'owned_table'), \
                patch.object(c, 'owned_units'), patch.object(c, 'systemctl'), \
                patch.object(c, 'unit_properties', return_value={'ActiveState': 'inactive'}), \
                self.assertRaises(OSError):
            c.cleanup(ENTRY, self.source)
        remove.assert_called_once_with(ENTRY, 'routing')
        self.assertEqual(c.read_marker(), ENTRY)

    def test_explicit_renewal_is_scoped_to_live_trial(self):
        with patch.object(c, 'clean_environment'), patch.object(c.os, 'geteuid', return_value=0), \
                patch.object(c.renewal, '_renew_locked') as renew, patch('sys.stdout', new=io.StringIO()), \
                patch('sys.stderr', new=io.StringIO()):
            self.assertEqual(c.main(['renew']), 1)
            renew.assert_not_called()
            stage.write_json(c.marker_path(), ENTRY, 0o600)
            held = set()
            @contextmanager
            def guard(which):
                held.add(which)
                try:
                    yield
                finally:
                    held.remove(which)
            def verify_handoff(*args, **kwargs):
                self.assertEqual(held, {'certificate'})
            renew.side_effect = verify_handoff
            with patch.object(c, 'members', return_value={s: self.container(s) for s in c.SERVICES}), \
                    patch.object(c, 'lifecycle_lock', side_effect=lambda: guard('lifecycle')), \
                    patch.object(certs, 'certificate_guard', side_effect=lambda: guard('certificate')):
                self.assertEqual(c.main(['renew']), 0)
            renew.assert_called_once_with(self.root, force=True)
            self.assertEqual(held, set())
            self.assertEqual(c.read_marker(), ENTRY)

    def test_cleanup_refuses_unowned_unit_but_removes_bridge_and_keeps_receipt(self):
        stage.write_json(c.marker_path(), ENTRY, 0o600)
        with patch.object(c, 'remove_member') as remove, patch.object(c, 'owned_table'), \
                patch.object(c, 'owned_units', side_effect=ValueError('override')), \
                patch.object(c, 'systemctl') as sysctl, self.assertRaises(ValueError):
            c.cleanup(ENTRY, self.source)
        sysctl.assert_not_called()
        self.assertEqual([item.args[1] for item in remove.call_args_list], ['routing', 'bridge'])
        self.assertEqual(c.read_marker(), ENTRY)


if __name__ == '__main__':
    unittest.main()
