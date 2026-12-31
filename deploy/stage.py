#!/usr/bin/env python3
"""Stage a new FlightWall companion configuration; never pull, start or route.

Run a reviewed release copy as root on the authorized Linux gateway. Only
creates a new root-private directory. The old enrollment, if selected, is read
but not modified. Network/daemon inspection is read-only. No secrets in logs.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import uuid

API_HOST = 'api.theflightwall.com'
BRIDGE_UID = 65532
PRIVATE = tuple(ipaddress.IPv4Network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
TOKEN = re.compile(r'[A-Za-z0-9_-]{43,128}')
VERSION = re.compile(r'v[0-9]+\.[0-9]+\.[0-9]+(?:-rc\.[0-9]+)?')
SAFE_PATH = re.compile(r'/[A-Za-z0-9_./-]+')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def command(*argv, timeout=20):
    return subprocess.run(argv, check=True, capture_output=True, timeout=timeout).stdout


def private_ip(value):
    ip = ipaddress.IPv4Address(value)
    require(any(ip in net for net in PRIVATE) and not ip.is_multicast, 'expected explicit private IPv4 address')
    return str(ip)


def network_settings(interface, device, listener, control, device_port, control_port):
    require(re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', interface) and interface != 'lo', 'dedicated ingress required')
    device, listener, control = map(private_ip, (device, listener, control))
    require(len({device, listener, control}) == 3, 'device, ingress and control IPs must be distinct')
    require(all(type(p) is int and 1024 <= p <= 65535 for p in (device_port, control_port)), 'invalid listener ports')
    return dict(interface=interface, device=device, listener=listener, control=control,
                device_port=device_port, control_port=control_port)


def read_file(path, limit, *, private=False):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        st = os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit, 'invalid bounded input file')
        if private:
            require(not st.st_mode & 0o077, 'source token is not owner-only')
        data = f.read(limit + 1)
        require(len(data) <= limit, 'input file too large')
        return data


def strict_json(data):
    def pairs(items):
        result = {}
        for k, v in items:
            require(k not in result, 'duplicate JSON key')
            result[k] = v
        return result
    return json.loads(data, object_pairs_hook=pairs)


def enrollment(display_id, label, token):
    require(type(display_id) is str and str(uuid.UUID(display_id, version=4)) == display_id, 'invalid display ID')
    require(type(label) is str and 1 <= len(label) <= 64 and label.isprintable(), 'invalid display label')
    require(type(token) is str and TOKEN.fullmatch(token), 'invalid token')
    return display_id, label, token


def migrated_enrollment(source, network):
    require(source.is_absolute() and source.resolve() == source and source.is_dir(), 'invalid migration directory')
    # A pinned directory descriptor prevents replacing an ancestor during read.
    dfd = os.open(source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        def read_at(name, limit, private=False):
            require(re.fullmatch(r'[A-Za-z0-9_.-]+', name) and name not in ('.', '..'), 'invalid migration filename')
            with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd), 'rb') as f:
                st = os.fstat(f.fileno())
                require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= limit, 'invalid migration input')
                if private:
                    require(not st.st_mode & 0o077, 'source token is not owner-only')
                data = f.read(limit + 1)
                require(len(data) <= limit, 'migration input too large')
                return data
        required = {'display_id', 'label', 'device_source', 'token_file', 'control_bind', 'control_port', 'device_bind', 'device_port', 'tls_cert', 'tls_key'}
        found = []
        for name in os.listdir(dfd):
            if not name.endswith('.json'):
                continue
            cfg = strict_json(read_at(name, 8192))
            if isinstance(cfg, dict) and required == cfg.keys():
                found.append(cfg)
        require(len(found) == 1, 'could not uniquely identify the original bridge configuration')
        cfg = found[0]
        for old, new in [('device_source', 'device'), ('device_bind', 'listener'), ('control_bind', 'control'), ('device_port', 'device_port'), ('control_port', 'control_port')]:
            require(cfg[old] == network[new] and type(cfg[old]) is type(network[new]), 'migration network differs from the original enrollment')
        token_path = Path(cfg['token_file'])
        require(token_path.parent == Path('/lab'), 'expected flat original /lab token file')
        token = read_at(token_path.name, 256, private=True).decode('ascii').strip()
        return enrollment(cfg['display_id'], cfg['label'], token)
    finally:
        os.close(dfd)


def preflight(network, source=None, container=None):
    addresses = strict_json(command('/usr/sbin/ip', '-j', '-4', 'addr', 'show'))
    ingress = [a for a in addresses if a.get('ifname') == network['interface'] and 'UP' in a.get('flags', [])]
    require(len(ingress) == 1, 'dedicated ingress is not up')
    infos = [i for i in ingress[0]['addr_info'] if i.get('local') == network['listener']]
    require(len(infos) == 1, 'ingress address not assigned')
    subnet = ipaddress.IPv4Network(f"{network['listener']}/{infos[0]['prefixlen']}", strict=False)
    device = ipaddress.IPv4Address(network['device'])
    control = ipaddress.IPv4Address(network['control'])
    require(device in subnet and device not in (subnet.network_address, subnet.broadcast_address) and control not in subnet, 'device must be on dedicated ingress, control on separate LAN')
    require(any(a.get('ifname') != network['interface'] and 'UP' in a.get('flags', []) and any(i.get('local') == str(control) for i in a.get('addr_info', [])) for a in addresses), 'control LAN address not assigned')
    routes = strict_json(command('/usr/sbin/ip', '-j', '-4', 'route', 'get', str(device)))
    require(len(routes) == 1 and routes[0].get('dev') == network['interface'] and 'gateway' not in routes[0], 'device is not directly routed through dedicated ingress')
    command('/usr/bin/docker', 'compose', 'version')
    require(not command('/usr/bin/docker', 'ps', '-a', '--filter', 'label=com.docker.compose.project=flightwall-display', '--format', '{{.ID}}').strip(), 'existing companion project found')
    if source:
        require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,100}', container or ''), 'invalid original container name')
        old = strict_json(command('/usr/bin/docker', 'inspect', container))[0]
        require(not old['State']['Running'] and old['HostConfig']['NetworkMode'] == 'host', 'original bridge must be stopped, with host networking')
        require(any(m['Source'] == str(source) and m['Destination'] == '/lab' for m in old['Mounts']), 'original bridge mount differs')
    tables = strict_json(command('/usr/sbin/nft', '-j', 'list', 'tables'))['nftables']
    require(not any(t.get('table', {}).get('name', '').startswith('flightwall_lab_') for t in tables), 'existing FlightWall routing table found')
    # Bind transient non-listening sockets only to rule out conflicts. Never
    # send traffic or start a server; activation must revalidate separately.
    for addr, port in [(network['listener'], network['device_port']), (network['control'], network['control_port'])]:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((addr, port))


def write(path, data, mode):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode), 'wb') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
        os.fchmod(f.fileno(), mode)


def write_json(path, value, mode):
    write(path, (json.dumps(value, indent=2) + '\n').encode(), mode)


def openssl(*args):
    return command('/usr/bin/openssl', *map(str, args), timeout=90)


def generate_ca(pki):
    ca_key, ca_cert = pki / 'ca.key', pki / 'ca.pem'
    openssl('req', '-x509', '-newkey', 'rsa:3072', '-nodes', '-sha256', '-days', '1825',
            '-subj', '/CN=FlightWall Local CA', '-keyout', ca_key, '-out', ca_cert,
            '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    ca_key.chmod(0o600)
    ca_cert.chmod(0o444)


def generate_leaf(pki, bridge, control, *, work=None, days=365):
    control = private_ip(control)
    require(type(days) is int and 1 <= days <= 365, 'invalid server certificate lifetime')
    ca_key, ca_cert = pki / 'ca.key', pki / 'ca.pem'
    work = pki if work is None else work
    key, cert, csr = bridge / 'key.pem', bridge / 'cert.pem', work / 'server.csr'
    ext = work / 'server.ext'
    # Keep a full day of margin between the leaf and its signing CA.
    openssl('x509', '-in', ca_cert, '-noout', '-checkend', str((days + 1) * 86400))
    openssl('req', '-new', '-newkey', 'rsa:2048', '-nodes', '-sha256', '-subj', '/CN=FlightWall Local Bridge', '-keyout', key, '-out', csr)
    write(ext, (f'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:{control}\n').encode(), 0o600)
    openssl('x509', '-req', '-in', csr, '-CA', ca_cert, '-CAkey', ca_key,
            '-set_serial', '0x' + secrets.token_hex(16), '-days', str(days), '-sha256', '-extfile', ext, '-out', cert)
    openssl('verify', '-purpose', 'sslserver', '-verify_ip', control, '-CAfile', ca_cert, cert)
    openssl('x509', '-in', cert, '-noout', '-checkend', str(min(30, days - 1) * 86400))
    key.chmod(0o600)
    cert.chmod(0o444)
    csr.unlink()
    ext.unlink()


def generate_pki(pki, bridge, routing, control):
    generate_ca(pki)
    generate_leaf(pki, bridge / 'tls', control)
    write(bridge / 'ca.pem', (pki / 'ca.pem').read_bytes(), 0o444)
    write(routing / 'ca.pem', (pki / 'ca.pem').read_bytes(), 0o444)


def require_separate_migration_root(root, source):
    # safe_root has already verified the destination is canonical. Reject
    # aliases for the source as well; compare path components, not strings.
    require(source.is_absolute() and source.resolve() == source and source.is_dir(),
            'invalid migration directory')
    require(not root.is_relative_to(source) and not source.is_relative_to(root),
            'staging destination must be separate from the original container mount')


def safe_root(root, *, migration_source=None):
    require(root.is_absolute() and SAFE_PATH.fullmatch(str(root)) and root.resolve() == root and root != Path('/'), 'expected a safe absolute destination')
    if migration_source is not None:
        require_separate_migration_root(root, migration_source)
    for parent in root.parents:
        st = parent.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022, 'destination ancestors must be root-owned and not writable by group/others')
    require(not root.exists() and not root.is_symlink(), 'destination already exists; refusing to overwrite')
    require(shutil.disk_usage(root.parent).free >= 512 * 1024**2, 'at least 512 MiB free required before staging; image pull needs additional space')


def stage(root, network, identity, version, compose, *, chown=os.chown):
    """Call only after safe_root/preflight. Tests may substitute chown locally."""
    require(VERSION.fullmatch(version), 'explicit version tag required')
    display_id, label, token = enrollment(*identity)
    # Atomic exclusive directory creation; never delete an existing root.
    root.mkdir(mode=0o700)
    try:
        for name, mode in [('bridge', 0o755), ('bridge/tls', 0o755), ('routing', 0o700), ('state', 0o700), ('pki', 0o700)]:
            p = root / name
            p.mkdir(mode=mode)
            p.chmod(mode)
        b, r = root / 'bridge', root / 'routing'
        generate_pki(root / 'pki', b, r, network['control'])
        write(b / 'token', (token + '\n').encode(), 0o600)
        write(r / 'token', (token + '\n').encode(), 0o600)
        chown(b / 'token', BRIDGE_UID, BRIDGE_UID)
        chown(b / 'tls/key.pem', BRIDGE_UID, BRIDGE_UID)
        write_json(b / 'bridge.json', dict(display_id=display_id, label=label, device_source=network['device'],
                   device_bind=network['listener'], control_bind=network['control'], device_port=network['device_port'],
                   control_port=network['control_port'], token_file='/config/token', tls_cert='/config/tls/cert.pem', tls_key='/config/tls/key.pem', tls_ca='/config/ca.pem'), 0o444)
        write_json(r / 'routing.json', dict(**network, display_id=display_id, api_hostname=API_HOST,
                   ca_file='/config/ca.pem', token_file='/config/token'), 0o600)
        write(root / 'compose.yaml', compose, 0o444)
        write(root / '.env', f'FLIGHTWALL_VERSION={version}\nFLIGHTWALL_ROOT={root}\n'.encode(), 0o600)
        # Persist directory metadata. No old files were edited; no activation.
        for path in [b / 'tls', b, r, root / 'pki', root / 'state', root, root.parent]:
            fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
    except BaseException:
        shutil.rmtree(root)
        raise


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--root', type=Path, default=Path('/var/lib/flightwall-display'))
    ap.add_argument('--version', required=True)
    ap.add_argument('--interface', required=True)
    ap.add_argument('--device', required=True)
    ap.add_argument('--listener', required=True)
    ap.add_argument('--control', required=True)
    ap.add_argument('--device-port', type=int, default=18080)
    ap.add_argument('--control-port', type=int, default=18081)
    ap.add_argument('--label', default='FlightWall Mini')
    ap.add_argument('--migrate-from', type=Path)
    ap.add_argument('--existing-container')
    a = ap.parse_args(argv)
    try:
        require(os.geteuid() == 0, 'run on authorized gateway with sudo')
        os.umask(0o077)
        require(VERSION.fullmatch(a.version), 'explicit version tag required')
        require(bool(a.migrate_from) == bool(a.existing_container), 'migration requires both original directory and container')
        n = network_settings(a.interface, a.device, a.listener, a.control, a.device_port, a.control_port)
        safe_root(a.root, migration_source=a.migrate_from)
        preflight(n, a.migrate_from, a.existing_container)
        identity = (migrated_enrollment(a.migrate_from, n) if a.migrate_from else
                    enrollment(str(uuid.uuid4()), a.label, secrets.token_urlsafe(32)))
        compose = read_file(Path(__file__).resolve().with_name('compose.yaml'), 32768)
        stage(a.root, n, identity, a.version, compose)
    except (ValueError, OSError, TypeError, KeyError, subprocess.SubprocessError):
        print('Staging stopped; check explicit gateway scope, free space, old enrollment, permissions and TLS prerequisites. No activation performed.', file=sys.stderr)
        return 1
    print(f'Staged configuration: {a.root}')
    print('Enrollment: ' + ('preserved; HA trust update required' if a.migrate_from else 'new local identity'))
    print('Local CA / server TLS validation: PASS (new private CA; 365-day leaf)')
    print('Old installation unchanged. No image pull, service startup or routing changes performed.')
    return 0


if __name__ == '__main__':
    sys.exit(main())

