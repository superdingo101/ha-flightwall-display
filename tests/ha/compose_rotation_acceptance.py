"""Disposable real-container rotation test; invoked only by its dedicated CI job.

Synthetic Docker resources are isolated in a private network. No host networking,
host configuration mounts, real display, vendor traffic, or live credentials.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import time

import pytest
import pytest_socket
from homeassistant.config_entries import SOURCE_USER
from homeassistant.data_entry_flow import FlowResultType

CONTROL = '172.30.250.10'
RELEASES = {
    'v0.1.0': 'beaf1ff057a12ac773ad359d94120c3119385a68',
    'v0.2.0-rc.1': '2c62a955fcb1536ac186e5b2959105f83b39ca15',
}
ENV = {
    'FLIGHTWALL_VERSION': 'v0.0.0-rc.1', 'FLIGHTWALL_INTERFACE': 'fwtest0',
    'FLIGHTWALL_DEVICE_IP': '10.99.0.42', 'FLIGHTWALL_LISTENER_IP': '10.99.0.1',
    'FLIGHTWALL_CONTROL_IP': CONTROL, 'FLIGHTWALL_DEVICE_PORT': '18080',
    'FLIGHTWALL_CONTROL_PORT': '18081', 'FLIGHTWALL_LABEL': 'Disposable acceptance',
}


@pytest.fixture
def hass_storage():
    """Exercise real durable HA trust and identity, not mocked storage."""
    return {}


def docker(*args, check=True):
    result = subprocess.run(['docker', *map(str, args)], capture_output=True, text=True,
                            env={**os.environ, **ENV},
                            timeout=120, check=False)
    if check and result.returncode:
        # Avoid logging command arguments, container output or synthetic secrets.
        raise RuntimeError('Disposable Docker operation failed')
    return result


@pytest.fixture
def deployment(tmp_path, request):
    ident = 'fw-accept-' + secrets.token_hex(6)
    names = {'sandbox': ident + '-sandbox-1', 'cert-service': ident + '-certificates-1',
             'bridge-service': ident + '-bridge-1', 'routing-service': ident + '-routing-1'}
    hosts = tmp_path / 'hosts'
    hosts.write_text('127.0.0.1 localhost\n1.1.1.1 api.theflightwall.com\n')
    hosts.chmod(0o644)
    # Docker daemon traverses the temporary path as root.
    for path in (tmp_path, tmp_path.parent, tmp_path.parent.parent):
        path.chmod(0o755)
    project = Path(__file__).resolve().parents[2]
    initial = getattr(request, 'param', 'ci')

    def files(version):
        override = tmp_path / f'compose-acceptance-{version}.json'

        def image(name):
            if version == 'ci':
                return f'flightwall-{name}:ci'
            return f'ghcr.io/superdingo101/flightwall-{name}:{version}'
        override.write_text(json.dumps({
            'services': {
                'sandbox': {'image': 'flightwall-routing:ci', 'entrypoint': ['sleep'],
                            'command': ['900'], 'cap_drop': ['ALL'], 'cap_add': ['NET_ADMIN'],
                            'networks': {'test': {'ipv4_address': CONTROL}}},
                'certificates': {'image': image('certificates'), 'restart': 'no'},
                'bridge': {'image': image('bridge'), 'restart': 'no',
                           'network_mode': 'service:sandbox',
                           'depends_on': {'sandbox': {'condition': 'service_started'}}},
                'routing': {'image': image('routing'), 'restart': 'no',
                            'network_mode': 'service:sandbox',
                            'depends_on': {'sandbox': {'condition': 'service_started'}},
                            'volumes': [f'{hosts}:/etc/hosts:ro']},
            },
            'networks': {'test': {'internal': True, 'ipam': {'config': [{'subnet': '172.30.250.0/24'}]}}},
        }))
        base = project / 'compose.yaml' if version == 'ci' else project / '.release-compose' / f'{version}.yaml'
        return base, override

    versions = ['ci'] if initial == 'ci' else list(RELEASES)
    configs = {version: files(version) for version in versions}
    current = initial

    def compose(*args, version=None, **kwargs):
        base, override = configs[version or current]
        return docker('compose', '-p', ident, '-f', base, '-f', override, *args, **kwargs)

    def switch(version):
        nonlocal current
        assert version in RELEASES and current in RELEASES
        compose('stop', 'routing', 'bridge', 'certificates')
        tables = docker('exec', names['sandbox'], 'nft', 'list', 'tables').stdout
        assert 'flightwall_lab_' not in tables
        current = version
        compose('up', '-d', '--wait', '--wait-timeout', '90', '--no-build', '--pull', 'never',
                '--no-deps', '--force-recreate', 'certificates')
        compose('up', '-d', '--wait', '--wait-timeout', '90', '--no-build', '--pull', 'never',
                '--no-deps', '--force-recreate', 'bridge', 'routing')

    names['switch'] = switch
    owned = False
    try:
        # Refuse the negligible but possible project-name collision.
        for args in (('ps', '-aq'), ('volume', 'ls', '-q'), ('network', 'ls', '-q')):
            result = docker(*args, '--filter', f'label=com.docker.compose.project={ident}')
            if result.stdout.strip():
                raise RuntimeError('Disposable Compose project name already in use')
        owned = True
        compose('up', '-d', '--wait', '--wait-timeout', '90', '--no-build', '--pull', 'never',
                'certificates', 'sandbox')
        docker('exec', names['sandbox'], 'ip', 'link', 'add', 'fwtest0', 'type', 'veth', 'peer', 'name', 'fwtest1')
        docker('exec', names['sandbox'], 'ip', 'addr', 'add', '10.99.0.1/24', 'dev', 'fwtest0')
        docker('exec', names['sandbox'], 'ip', 'link', 'set', 'fwtest0', 'up')
        docker('exec', names['sandbox'], 'ip', 'link', 'set', 'fwtest1', 'up')
        compose('up', '-d', '--wait', '--wait-timeout', '90', '--no-build', '--pull', 'never',
                'bridge', 'routing')
        yield names
    finally:
        if owned:
            # Use the superset of named volumes even after rolling back to
            # the earlier four-volume Compose configuration.
            compose('down', '--volumes', '--remove-orphans', version=versions[-1], check=False)


def cert_query(names, code):
    return docker('exec', names['cert-service'], 'python', '-c', code).stdout


async def wait_for(hass, condition, *, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if await hass.async_add_executor_job(condition):
            return
        await asyncio.sleep(1)
    raise AssertionError('Disposable rotation did not reach the expected stage')


async def test_real_containers_and_ha_rotate_after_controller_recovers(hass, deployment):
    pytest_socket.enable_socket()
    pytest_socket.socket_allow_hosts(['127.0.0.1', CONTROL], allow_unix_socket=True)
    names = deployment
    read = lambda code: cert_query(names, code)
    def bridge_ready():
        try:
            with socket.create_connection((CONTROL, 18081), timeout=1):
                return True
        except OSError:
            return False

    await wait_for(hass, bridge_ready, timeout=45)
    identity = json.loads(await hass.async_add_executor_job(
        read, "from pathlib import Path; print(Path('/pki/installation/identity.json').read_text())"))
    old_ca = await hass.async_add_executor_job(
        read, "from pathlib import Path; print(Path('/pki/installation/ca.pem').read_text())")
    result = await hass.config_entries.flow.async_init('flightwall_display', context={'source': SOURCE_USER})
    result = await hass.config_entries.flow.async_configure(result['flow_id'], {
        'endpoint': f'https://{CONTROL}:18081', 'token': identity['token'], 'ca_certificate': old_ca,
    })
    assert result['type'] == FlowResultType.CREATE_ENTRY
    entry = result['result']
    await hass.async_block_till_done()
    coordinator = entry.runtime_data

    async def refresh():
        await coordinator.async_refresh()
        await hass.async_block_till_done()

    async def wait_refresh(condition, *, timeout=90):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            await refresh()
            if await hass.async_add_executor_job(condition):
                return
            await asyncio.sleep(1)
        raise AssertionError('HA and disposable services did not reach the expected stage')

    exists = lambda path: docker('exec', names['cert-service'], 'test', '-e', path, check=False).returncode == 0
    await wait_refresh(lambda: exists('/pki/installation/ha-identity.pub'))
    await coordinator.client.show(identity['display_id'], 'ROTATION TEST', '', 300)
    initial = await coordinator.client.status(identity['display_id'])
    assert initial['desired_state'] == 'message'

    # Stop the real routing controller before preparing the candidate. The
    # certificate scheduler must not switch merely because HA adopts overlap.
    await hass.async_add_executor_job(docker, 'stop', names['routing-service'])
    prepare = """from pathlib import Path
import compose_pki as p, os
network = p.configuration(os.environ)
with p.locked(Path('/pki')):
    p.prepare_rotation(Path('/pki'), Path('/bridge'), Path('/routing'), network)
"""
    await hass.async_add_executor_job(read, prepare)
    await hass.async_add_executor_job(docker, 'restart', names['cert-service'])
    await wait_refresh(lambda: exists('/pki/rotation-candidate/overlap.json'))
    await wait_refresh(lambda: read(
        "from pathlib import Path; print(Path('/bridge/ca.pem').read_text().count('BEGIN CERTIFICATE'))"
    ).strip() == '2')
    # The bridge refreshes its TLS generation on a new handshake; HA can
    # otherwise keep its already-open connection alive indefinitely here.
    def reload_bridge_tls():
        context = ssl.create_default_context(cadata=old_ca)
        with socket.create_connection((CONTROL, 18081), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname=CONTROL):
                pass
    await hass.async_add_executor_job(reload_bridge_tls)
    candidate_ca = await hass.async_add_executor_job(
        read, "from pathlib import Path; print(Path('/pki/rotation-candidate/ca.pem').read_text())")
    old_fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(old_ca)).hexdigest()
    candidate_fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(candidate_ca)).hexdigest()
    await wait_refresh(lambda: (
        set(coordinator.trusted_ca_sha256) == {old_fingerprint, candidate_fingerprint}
        and coordinator.data.get('ha_verified_active_ca_sha256') == old_fingerprint
    ))
    overlap_status = await coordinator.client.status(identity['display_id'])
    assert overlap_status['tls']['active_ca_sha256'] == old_fingerprint
    assert coordinator.data['ha_verified_active_ca_sha256'] == old_fingerprint
    assert coordinator.data['ha_verified_bridge_leaf_sha256'] == overlap_status['tls']['leaf_sha256']
    await asyncio.sleep(7)
    await refresh()
    assert await hass.async_add_executor_job(read, "from pathlib import Path; print(Path('/pki/installation/ca.pem').read_text())") == old_ca
    assert not await hass.async_add_executor_job(exists, '/pki/rotation-candidate/switch.json')

    await hass.async_add_executor_job(docker, 'start', names['routing-service'])
    await wait_refresh(lambda: not exists('/pki/rotation-candidate'), timeout=120)
    new_ca = await hass.async_add_executor_job(read, "from pathlib import Path; print(Path('/pki/installation/ca.pem').read_text())")
    assert new_ca != old_ca
    await refresh()
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    coordinator = entry.runtime_data
    new_fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(new_ca)).hexdigest()
    assert coordinator.trusted_ca_sha256 == [new_fingerprint]
    after = await coordinator.client.status(identity['display_id'])
    assert after['epoch'] == initial['epoch']
    assert after['revision'] == initial['revision']
    assert after['desired_state'] == 'message'
    assert 0 < after['remaining_seconds'] <= initial['remaining_seconds']
    await coordinator.client.clear(identity['display_id'])
    assert (await coordinator.client.status(identity['display_id']))['desired_state'] == 'idle'


@pytest.mark.parametrize('deployment', ['v0.1.0'], indirect=True)
async def test_published_upgrade_and_pre_rotation_rollback_preserve_enrollment(hass, deployment):
    """Switch released companions in place while retaining the same HA entry.

    This does not authorize downgrading after a CA overlap or rotation.
    The HA runtime here uses the candidate integration throughout, which
    also checks that it can talk to the previous bridge during the upgrade.
    """
    pytest_socket.enable_socket()
    pytest_socket.socket_allow_hosts(['127.0.0.1', CONTROL], allow_unix_socket=True)
    names = deployment
    read = lambda code: cert_query(names, code)

    def bridge_ready():
        try:
            with socket.create_connection((CONTROL, 18081), timeout=1):
                return True
        except OSError:
            return False

    def read_path(path):
        return read(f'from pathlib import Path; print(Path({path!r}).read_text())').strip()

    def routing_armed():
        result = docker('exec', names['sandbox'], 'nft', 'list', 'tables')
        return result.stdout.count('flightwall_lab_') == 1

    await wait_for(hass, bridge_ready, timeout=45)
    await wait_for(hass, routing_armed, timeout=45)
    identity = json.loads(await hass.async_add_executor_job(read_path, '/pki/installation/identity.json'))
    ca = await hass.async_add_executor_job(read_path, '/pki/installation/ca.pem')
    owner = await hass.async_add_executor_job(read_path, '/state/owner-id')
    def target_active():
        result = docker('exec', names['sandbox'], 'nft', 'list', 'set', 'ip',
                        'flightwall_lab_' + owner[:16], 'active_targets')
        return '1.1.1.1' in result.stdout

    original_identity_hash = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
    result = await hass.config_entries.flow.async_init('flightwall_display', context={'source': SOURCE_USER})
    result = await hass.config_entries.flow.async_configure(result['flow_id'], {
        'endpoint': f'https://{CONTROL}:18081', 'token': identity['token'], 'ca_certificate': ca,
    })
    assert result['type'] == FlowResultType.CREATE_ENTRY
    entry = result['result']
    await hass.async_block_till_done()
    entry_data_hash = hashlib.sha256(json.dumps(dict(entry.data), sort_keys=True).encode()).hexdigest()

    async def verify_current(headline=None):
        await wait_for(hass, bridge_ready, timeout=45)
        await wait_for(hass, routing_armed, timeout=45)
        assert await hass.config_entries.async_reload(entry.entry_id)
        await hass.async_block_till_done()
        assert hashlib.sha256(json.dumps(dict(entry.data), sort_keys=True).encode()).hexdigest() == entry_data_hash
        coordinator = entry.runtime_data
        actual = json.loads(await hass.async_add_executor_job(read_path, '/pki/installation/identity.json'))
        assert hashlib.sha256(json.dumps(actual, sort_keys=True).encode()).hexdigest() == original_identity_hash
        assert await hass.async_add_executor_job(read_path, '/pki/installation/ca.pem') == ca
        assert await hass.async_add_executor_job(read_path, '/state/owner-id') == owner
        tables = await hass.async_add_executor_job(docker, 'exec', names['sandbox'], 'nft', 'list', 'tables')
        assert f'table ip flightwall_lab_{owner[:16]}' in tables.stdout
        before = await coordinator.client.status(identity['display_id'])
        assert before['desired_state'] == 'idle'
        await wait_for(hass, lambda: not target_active(), timeout=10)
        await coordinator.client.show(identity['display_id'], 'UPGRADE TEST', '', 30, headline=headline)
        shown = await coordinator.client.status(identity['display_id'])
        assert shown['desired_state'] == 'message'
        assert shown['revision'] == before['revision'] + 1
        await wait_for(hass, target_active, timeout=10)
        await coordinator.client.clear(identity['display_id'])
        assert (await coordinator.client.status(identity['display_id']))['desired_state'] == 'idle'
        await wait_for(hass, lambda: not target_active(), timeout=10)

    await verify_current()
    await hass.async_add_executor_job(names['switch'], 'v0.2.0-rc.1')
    await verify_current(headline='UPGRADE CHECK')

    # Wait until the background registration is durable, then prove the
    # original CA remains active and no overlap/candidate is present.
    async def registered():
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            await entry.runtime_data.async_refresh()
            result = await hass.async_add_executor_job(lambda: docker(
                'exec', names['cert-service'], 'test', '-f', '/pki/installation/ha-identity.pub', check=False))
            if result.returncode == 0:
                return
            await asyncio.sleep(1)
        raise AssertionError('Candidate HA identity registration did not complete')

    await registered()
    pending = await hass.async_add_executor_job(
        lambda: docker('exec', names['cert-service'], 'test', '-e', '/pki/rotation-candidate', check=False))
    assert pending.returncode == 1
    await hass.async_add_executor_job(names['switch'], 'v0.1.0')
    await verify_current()
