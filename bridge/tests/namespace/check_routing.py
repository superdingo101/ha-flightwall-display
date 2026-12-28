"""Kernel acceptance with invented endpoints. Run ONLY in a fresh network namespace.

No external routes or interfaces are allowed. Uses a nested peer namespace and
local HTTP stand-ins, never real upstream traffic, credentials or captured data.
"""
from dataclasses import replace
import http.server
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from uuid import uuid4

from routing.lease import API_HOSTNAME, NftLease, Settings


def cmd(*args):
    return subprocess.check_output(args, text=True)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.server.marker.encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


def check():
    # Prevent executing test mutations on a host or in a nonempty namespace.
    if os.geteuid() != 0 or {entry['ifname'] for entry in json.loads(cmd('ip', '-j', 'link', 'show'))} != {'lo'}:
        raise RuntimeError('requires root in a fresh, isolated network namespace')
    if json.loads(cmd('ip', '-j', 'route', 'show')):
        raise RuntimeError('unexpected routes')
    cfg = Settings('fwlab0', '10.42.0.100', '10.42.0.1', 18080,
                   ('93.184.216.34',), '10.42.0.1', 18081, str(uuid4()), '/unused', 'a' * 43)
    peer = subprocess.Popen(['unshare', '--net', sys.executable, '-u', '-c',
                             'import time; print("ready"); time.sleep(90)'], stdout=subprocess.PIPE, text=True)
    servers = []
    route = NftLease(cfg)
    try:
        assert peer.stdout.readline().strip() == 'ready'
        def inside(*args):
            return cmd('nsenter', '-t', str(peer.pid), '-n', *args)
        cmd('ip', 'link', 'set', 'lo', 'up')
        cmd('ip', 'link', 'add', 'fwlab0', 'type', 'veth', 'peer', 'name', 'fwpeer0')
        cmd('ip', 'link', 'set', 'fwpeer0', 'netns', str(peer.pid))
        cmd('ip', 'addr', 'add', '10.42.0.1/24', 'dev', 'fwlab0')
        cmd('ip', 'link', 'set', 'fwlab0', 'up')
        inside('ip', 'link', 'set', 'fwpeer0', 'up')
        inside('ip', 'addr', 'add', '10.42.0.100/24', 'dev', 'fwpeer0')
        inside('ip', 'addr', 'add', '10.42.0.101/24', 'dev', 'fwpeer0')
        for target in ('93.184.216.34', '93.184.216.35'):
            cmd('ip', 'addr', 'add', target + '/32', 'dev', 'lo')
            inside('ip', 'route', 'add', target + '/32', 'via', '10.42.0.1')
        for host, port, marker in (('93.184.216.34', 80, 'NORMAL'), ('93.184.216.35', 80, 'OTHER'),
                                   ('93.184.216.34', 443, 'PORT443'), ('10.42.0.1', 18080, 'LOCAL'),
                                   ('10.42.0.1', 18081, 'CONTROL'),
                                   ('93.184.216.34', 18081, 'OTHERCONTROL')):
            server = http.server.ThreadingHTTPServer((host, port), Handler)
            server.marker = marker
            servers.append(server)
            threading.Thread(target=server.serve_forever, daemon=True).start()

        def poll(expected, source='10.42.0.100', target='93.184.216.34', port=80):
            actual = inside('curl', '--noproxy', '*', '--interface', source,
                            '--silent', '--fail', '--max-time', '2', '-X', 'POST',
                            f'http://{target}:{port}/v2/flights')
            assert actual == expected, (actual, expected)

        route.start()
        poll('NORMAL')
        route.renew(5000)
        poll('LOCAL')
        poll('NORMAL', source='10.42.0.101')
        poll('OTHER', target='93.184.216.35')
        poll('PORT443', port=443)
        route.renew(0)
        poll('NORMAL')
        # Kernel expiration without invoking renew/close: the same condition as
        # a supervisor killed immediately after installing a finite lease.
        route.renew(1000)
        poll('LOCAL')
        time.sleep(1.25)
        poll('NORMAL')
        route.close()
        poll('NORMAL')
        tables = json.loads(cmd('nft', '-j', 'list', 'tables'))
        assert not any(x.get('table', {}).get('name') == route.table for x in tables['nftables'])
        print('Kernel scoped diversion, idle restoration, unrelated client/target/port isolation, expiry and cleanup: PASS')
        # Simulated DNS refresh snapshots, using the same invented local
        # endpoints. Do not resolve or connect to the real vendor.
        route = NftLease(replace(cfg, destinations=(), api_hostname=API_HOSTNAME))
        route.start()
        poll('NORMAL')
        poll('OTHER', target='93.184.216.35')
        route.renew(5000, destinations=('93.184.216.34', '93.184.216.35'))
        poll('LOCAL')
        poll('LOCAL', target='93.184.216.35')
        poll('NORMAL', source='10.42.0.101')
        poll('PORT443', port=443)
        route.renew(5000, destinations=('93.184.216.35',))
        poll('NORMAL')
        poll('LOCAL', target='93.184.216.35')
        route.renew(0, destinations=())
        poll('NORMAL')
        poll('OTHER', target='93.184.216.35')
        route.renew(1000, destinations=('93.184.216.35',))
        poll('LOCAL', target='93.184.216.35')
        time.sleep(1.25)
        poll('OTHER', target='93.184.216.35')
        route.close()
        tables = json.loads(cmd('nft', '-j', 'list', 'tables'))
        assert not any(x.get('table', {}).get('name') == route.table for x in tables['nftables'])
        print('Kernel dynamic scope replacement, clear on DNS loss, expiry and cleanup: PASS')
        # Exercise the exact launcher fault in isolation. Loopback-originated
        # requests to one invented local control port alone must time out.
        spec = importlib.util.spec_from_file_location("lab", Path(__file__).resolve().parents[3] /
                                                      "tools/physical-on-demand.py")
        lab = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(lab)
        route = NftLease(cfg)
        route.start()
        lab.verify_local_control_route(cfg.control)
        def local_poll(address, port):
            return subprocess.run(["curl", "--noproxy", "*", "--silent", "--fail",
                                   "--max-time", "1", "-X", "POST", f"http://{address}:{port}/v2/flights"],
                                  capture_output=True, text=True, timeout=3)
        assert local_poll(cfg.control, cfg.control_port).stdout == "CONTROL"
        batch = lab.control_outage_batch(route.table, cfg.control, cfg.control_port, seconds=8)
        route.apply(batch)
        assert lab.control_outage_state(route.table) == (True, 0)
        assert local_poll(cfg.control, cfg.control_port).returncode == 28
        enabled, dropped = lab.control_outage_state(route.table)
        assert enabled and dropped > 0
        assert local_poll(cfg.control, cfg.device_port).stdout == "LOCAL"
        assert local_poll("93.184.216.34", cfg.control_port).stdout == "OTHERCONTROL"
        poll("CONTROL", target=cfg.control, port=cfg.control_port)
        poll("NORMAL")
        poll("OTHER", target="93.184.216.35")
        assert lab.control_outage_state(route.table)[0]
        deadline = time.monotonic() + 12
        while lab.control_outage_state(route.table)[0]:
            assert time.monotonic() < deadline
            time.sleep(.2)
        assert local_poll(cfg.control, cfg.control_port).stdout == "CONTROL"
        route.close()
        tables = json.loads(cmd("nft", "-j", "list", "tables"))
        assert not any(x.get("table", {}).get("name") == route.table for x in tables["nftables"])
        print("Kernel scoped local control timeout, unrelated address/port/peer isolation, automatic expiry and cleanup: PASS")

    finally:
        route.close()
        for server in servers:
            server.shutdown()
            server.server_close()
        peer.terminate()
        peer.wait(timeout=5)


if __name__ == '__main__':
    check()
