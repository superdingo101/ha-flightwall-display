"""Exercise durable ownership and kernel cleanup in a network-none container.

Never execute on a gateway. Assert fresh network namespace before mutation.
"""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from uuid import uuid4

from routing import lease, service


def main():
    def ip(*args):
        return json.loads(subprocess.check_output([lease.IP, '-j', *args]))
    assert os.geteuid() == 0
    assert {item['ifname'] for item in ip('link', 'show')} == {'lo'}
    assert not ip('route', 'show')
    assert not [obj for obj in service.nft_objects('list', 'tables') if 'table' in obj]
    config = lease.Settings('fwlab0', '10.42.0.100', '10.42.0.1', 18080, (),
                            '10.42.0.1', 18081, str(uuid4()), '/unused', 'a' * 43,
                            lease.API_HOSTNAME)
    with tempfile.TemporaryDirectory(dir='/state') as directory:
        state = Path(directory)
        with lease.gateway_guard():
            try:
                with lease.gateway_guard():
                    raise AssertionError('second controller acquired same guard')
            except OSError:
                pass
            first = service.OwnedLease(config, state)
            first.start()
            first.renew(500, destinations=('93.184.216.34',))
            # No close: same leftover table as an abrupt process exit. Kernel
            # deadlines are independent of the controller and durable identity.
            time.sleep(1)
            second = service.OwnedLease(config, state)
            try:
                second.start()
                assert first.table == second.table
                # The marker was proven in real nft JSON. Startup created an
                # empty target set, never a revived active message.
                rows = service.nft_objects('list', 'set', 'ip', second.table, 'active_targets')
                assert not any(row.get('set', {}).get('elem') for row in rows)
                second.renew(500, destinations=('93.184.216.34',))
            finally:
                second.close()
            assert not [obj for obj in service.nft_objects('list', 'tables') if 'table' in obj]
    print('Isolated service-owned table creation, guard, recovery and cleanup: PASS')


if __name__ == '__main__':
    main()
