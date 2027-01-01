"""Shared-LAN kernel proof: fresh synthetic namespace topology only.

Two Ethernet clients share a bridge; the gateway really forwards to a separate
upstream namespace. Public-looking addresses are assigned locally, with no
external links. No vendor traffic, stock device or production network involved.
"""
from contextlib import ExitStack
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from uuid import uuid4

from routing.lease import API_HOSTNAME, Settings
from lab.shared_ingress import SharedIngressLabLease

DEVICE, OTHER, GATEWAY = '10.42.0.100', '10.42.0.101', '10.42.0.1'
MAC, OTHER_MAC = '02:00:00:00:00:01', '02:00:00:00:00:02'
TARGET, ANOTHER = '93.184.216.34', '93.184.216.35'
SERVER = """
import http.server, json, ssl, sys, threading, time
class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.server.marker.encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *_):
        pass
for host, port, marker, cert, key in json.loads(sys.argv[1]):
    server = http.server.ThreadingHTTPServer((host, port), Handler)
    server.marker = marker
    if cert:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
print('ready', flush=True)
time.sleep(120)
"""


def cmd(*args):
    return subprocess.check_output(args, text=True, timeout=8)


def ready_process(stack, args):
    process = subprocess.Popen(args, stdout=subprocess.PIPE, text=True)
    def cleanup():
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
        process.stdout.close()
    stack.callback(cleanup)
    # A readiness pipe with a deadline, including errors before startup.
    import select
    assert select.select([process.stdout], [], [], 5)[0], 'process readiness timed out'
    assert process.stdout.readline().strip() == 'ready', 'process failed to start'
    return process


def check():
    if (os.geteuid() != 0
            or {entry['ifname'] for entry in json.loads(cmd('ip', '-j', 'link', 'show'))} != {'lo'}
            or json.loads(cmd('ip', '-j', 'route', 'show'))
            or any('table' in entry for entry in json.loads(cmd('nft', '-j', 'list', 'tables'))['nftables'])):
        raise RuntimeError('requires root in a fresh isolated network namespace')

    cfg = Settings('fwlan0', DEVICE, GATEWAY, 18080, (), GATEWAY, 18081,
                   str(uuid4()), '/unused', 'unused', API_HOSTNAME)
    # A sentinel foreign table tests that cleanup never flushes other owners.
    cmd('nft', 'add', 'table', 'ip', 'foreign_lab')
    with ExitStack() as stack:
        stack.callback(cmd, 'nft', 'delete', 'table', 'ip', 'foreign_lab')

        def namespace():
            return ready_process(stack, ['unshare', '--net', sys.executable, '-u', '-c',
                                         'import time; print("ready", flush=True); time.sleep(120)'])

        device, other, upstream = namespace(), namespace(), namespace()

        def inside(ns, *args):
            return cmd('nsenter', '-t', str(ns.pid), '-n', *args)

        def attach(ns, host_if, peer_if, address, *, mac=None, bridge=None):
            cmd('ip', 'link', 'add', host_if, 'type', 'veth', 'peer', 'name', peer_if)
            cmd('ip', 'link', 'set', peer_if, 'netns', str(ns.pid))
            if bridge:
                cmd('ip', 'link', 'set', host_if, 'master', bridge)
            cmd('ip', 'link', 'set', host_if, 'up')
            inside(ns, 'ip', 'link', 'set', 'lo', 'up')
            if mac:
                inside(ns, 'ip', 'link', 'set', peer_if, 'address', mac)
            inside(ns, 'ip', 'addr', 'add', address, 'dev', peer_if)
            inside(ns, 'ip', 'link', 'set', peer_if, 'up')

        cmd('ip', 'link', 'set', 'lo', 'up')
        cmd('ip', 'link', 'add', cfg.interface, 'type', 'bridge')
        cmd('ip', 'addr', 'add', GATEWAY + '/24', 'dev', cfg.interface)
        cmd('ip', 'link', 'set', cfg.interface, 'up')
        attach(device, 'fwdev0', 'peer0', DEVICE + '/24', mac=MAC, bridge=cfg.interface)
        attach(other, 'fwoth0', 'peer0', OTHER + '/24', mac=OTHER_MAC, bridge=cfg.interface)
        attach(upstream, 'fwup0', 'peer0', '10.43.0.2/24')
        cmd('ip', 'addr', 'add', '10.43.0.1/24', 'dev', 'fwup0')
        for ns in (device, other):
            inside(ns, 'ip', 'route', 'add', 'default', 'via', GATEWAY)
        for target in (TARGET, ANOTHER):
            inside(upstream, 'ip', 'addr', 'add', target + '/32', 'dev', 'lo')
            cmd('ip', 'route', 'add', target + '/32', 'via', '10.43.0.2')
        inside(upstream, 'ip', 'route', 'add', '10.42.0.0/24', 'via', '10.43.0.1')
        # Namespace-local forwarding only.
        cmd('sysctl', '-w', 'net.ipv4.ip_forward=1')

        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        cert, key = str(tmp / 'cert.pem'), str(tmp / 'key.pem')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-keyout', key, '-out', cert, '-days', '1', '-subj', '/CN=synthetic',
                        '-addext', f'subjectAltName=IP:{TARGET}'],
                       check=True, capture_output=True, timeout=8)

        def serve(ns, listeners):
            prefix = ['nsenter', '-t', str(ns.pid), '-n'] if ns else []
            return ready_process(stack, prefix + [sys.executable, '-u', '-c', SERVER,
                                                  json.dumps(listeners)])

        local = serve(None, [(GATEWAY, 18080, 'LOCAL', None, None),
                             (GATEWAY, 18081, 'CONTROL', None, None)])
        serve(upstream, [(TARGET, 80, 'NORMAL', None, None),
                         (ANOTHER, 80, 'OTHER', None, None),
                         (TARGET, 443, 'TLS', cert, key)])
        serve(other, [(OTHER, 80, 'L2', None, None)])

        def poll(expected, ns=device, source=DEVICE, target=TARGET, port=80, tls=False):
            args = ['nsenter', '-t', str(ns.pid), '-n', 'curl', '--noproxy', '*',
                    '--interface', source, '--silent', '--show-error', '--fail',
                    '--max-time', '1.5', '-X', 'POST']
            if tls:
                args += ['--cacert', cert]
            args += [f'{"https" if tls else "http"}://{target}:{port}/v2/flights']
            result = subprocess.run(args, text=True, capture_output=True, timeout=5)
            if expected is None:
                assert (result.returncode, result.stdout) == (28, ''), result
            else:
                assert (result.returncode, result.stdout) == (0, expected), result

        def assert_tables(*ours):
            names = {entry['table']['name'] for entry in json.loads(cmd('nft', '-j', 'list', 'tables'))['nftables']
                     if 'table' in entry}
            assert names == {'foreign_lab', *ours}, names

        route = SharedIngressLabLease(cfg, MAC)
        route.start()
        stack.callback(route.close)
        assert_tables(route.table)
        poll('NORMAL')
        poll(None, target=GATEWAY, port=18080)
        route.renew(5000, destinations=(TARGET,))
        poll('LOCAL')
        poll('NORMAL', ns=other, source=OTHER)
        # Same MAC, wrong IPv4 is not enrolled.
        inside(device, 'ip', 'addr', 'add', '10.42.0.102/24', 'dev', 'peer0')
        poll('NORMAL', source='10.42.0.102')
        poll('OTHER', target=ANOTHER)
        poll('TLS', port=443, tls=True)
        poll('CONTROL', target=GATEWAY, port=18081)
        poll('CONTROL', ns=other, source=OTHER, target=GATEWAY, port=18081)
        poll('L2', target=OTHER)
        poll(None, target=GATEWAY, port=18080)
        poll(None, ns=other, source=OTHER, target=GATEWAY, port=18080)
        poll(None, ns=upstream, source='10.43.0.2', target=GATEWAY, port=18080)

        # Correct IPv4 with a different MAC: avoid duplicate addresses, move
        # the enrolled IP temporarily to the other peer and clear stale ARP.
        inside(device, 'ip', 'addr', 'del', DEVICE + '/24', 'dev', 'peer0')
        inside(other, 'ip', 'addr', 'add', DEVICE + '/24', 'dev', 'peer0')
        cmd('ip', 'neigh', 'flush', 'dev', cfg.interface)
        route.renew(5000, destinations=(TARGET,))
        poll('NORMAL', ns=other, source=DEVICE)
        poll(None, ns=other, source=DEVICE, target=GATEWAY, port=18080)
        inside(other, 'ip', 'addr', 'del', DEVICE + '/24', 'dev', 'peer0')
        inside(device, 'ip', 'addr', 'add', DEVICE + '/24', 'dev', 'peer0')
        # Removing the primary address can also remove the connected and
        # default routes. Restore the original client's explicit gateway.
        inside(device, 'ip', 'route', 'replace', 'default', 'via', GATEWAY, 'dev', 'peer0')
        cmd('ip', 'neigh', 'flush', 'dev', cfg.interface)
        route.renew(5000, destinations=(ANOTHER,))
        poll('NORMAL')
        poll('LOCAL', target=ANOTHER)
        route.renew(0, destinations=())
        poll('NORMAL')
        poll('OTHER', target=ANOTHER)
        poll(None, target=GATEWAY, port=18080)
        route.renew(1000, destinations=(TARGET,))
        poll('LOCAL')
        time.sleep(1.25)
        poll('NORMAL')
        # Stop the plaintext listener before removing its guard.
        local.terminate()
        local.wait(timeout=5)
        route.close()
        assert_tables()
        poll('NORMAL')

        # A separate disposable controller process really dies after applying
        # a lease. The kernel must expire it without Python cleanup.
        local = serve(None, [(GATEWAY, 18080, 'LOCAL', None, None)])
        child_code = f"""
from routing.lease import Settings, API_HOSTNAME
from lab.shared_ingress import SharedIngressLabLease
import time
route = SharedIngressLabLease(Settings('fwlan0', {DEVICE!r}, {GATEWAY!r}, 18080,
    (), {GATEWAY!r}, 18081, 'unused', '/unused', 'unused', API_HOSTNAME), {MAC!r})
route.start()
route.renew(5000, destinations=({TARGET!r},))
print('ready', flush=True)
print(route.table, flush=True)
time.sleep(120)
"""
        child = ready_process(stack, [sys.executable, '-u', '-c', child_code])
        table = child.stdout.readline().strip()
        assert table.startswith('flightwall_lab_') and len(table) == len('flightwall_lab_') + 16
        assert_tables(table)
        poll('LOCAL')
        child.kill()
        child.wait(timeout=5)
        time.sleep(5.25)
        poll('NORMAL')
        poll(None, target=GATEWAY, port=18080)
        poll('NORMAL', ns=other, source=OTHER)
        poll('TLS', port=443, tls=True)
        local.terminate()
        local.wait(timeout=5)
        cmd('nft', 'delete', 'table', 'ip', table)
        assert_tables()
        print('Shared ingress: actual forwarding, dual identity, direct L2, TLS, control, '
              'listener isolation, DNS-scope replacement/clear, expiry, SIGKILL and cleanup: PASS')


if __name__ == '__main__':
    check()
