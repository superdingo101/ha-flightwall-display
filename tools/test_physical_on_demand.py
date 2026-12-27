"""Offline tests for the owner-run launcher. No real Docker/network commands."""
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("physical", Path(__file__).with_name("physical-on-demand.py"))
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)

class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.scope = patch.multiple(lab, DEVICE="10.0.0.2", INTERFACE="wlan0", OLD="original-test-container")
        self.scope.start()
        self.addCleanup(self.scope.stop)

    def test_target_only_exact_post_and_repeated_public_address(self):
        output = "12:01 IP 10.0.0.2.12345 > 93.184.216.34.80: tcp 512\n" * 2
        with patch.object(lab, "cmd", return_value=subprocess.CompletedProcess([], 0, output, "")) as run, patch.object(lab, "say"):
            self.assertEqual(lab.discover_target(), "93.184.216.34")
            args = run.call_args.args
            self.assertIn("-c", args)
            self.assertIn("src host 10.0.0.2 and tcp dst port 80", args[-1])
            self.assertIn("0x504f5354", args[-1])
            self.assertIn("0x67687473", args[-1])
            self.assertNotIn("-w", args)

    def test_target_rejects_no_repeat_private_and_changed_destinations(self):
        for output in ("", "IP 10.0.0.2.5 > 192.168.0.10.80: tcp 15\n"*2,
                       "IP 10.0.0.2.5 > 93.184.216.34.80: tcp 15\n"
                       "IP 10.0.0.2.5 > 8.8.8.8.80: tcp 15\n"):
            with self.subTest(output=output), patch.object(lab, "cmd", return_value=subprocess.CompletedProcess([], 0, output, "")), patch.object(lab, "say"):
                with self.assertRaises(lab.PreflightError):
                    lab.discover_target()

    def test_timeout_fails_before_routing(self):
        with patch.object(lab, "cmd", side_effect=subprocess.TimeoutExpired("tcpdump", 40)), patch.object(lab, "say"):
            with self.assertRaises(lab.PreflightError):
                lab.discover_target()

    def test_cleanup_exact_scope_and_idempotent(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            ident = "0123456789abcdef"
            lab.owner_write(root / "scope.json", json.dumps({"id": ident}))
            unit = "flightwall-on-demand-" + ident
            table = "flightwall_lab_" + ident
            other_table = "flightwall_lab_0000000000000000"
            table_set = {table, other_table}
            containers = {unit, lab.OLD, "homeassistant"}
            def fake_cmd(*args, **kw):
                if args[:4] == (lab.NFT, "delete", "table", "ip"):
                    table_set.remove(args[4])
                elif args[:3] == ("docker", "rm", "-f"):
                    containers.remove(args[3])
                elif args[:3] == ("docker", "ps", "-a"):
                    return subprocess.CompletedProcess(args, 0, "\n".join(containers), "")
                else:
                    self.fail(str(args))
                return subprocess.CompletedProcess(args, 0, "", "")
            with patch.object(lab, "cmd", side_effect=fake_cmd), patch.object(lab, "tables", side_effect=lambda: table_set.copy()), patch.object(lab, "say"):
                lab.cleanup(root)
                lab.cleanup(root)
            self.assertEqual(table_set, {other_table})
            self.assertEqual(containers, {lab.OLD, "homeassistant"})

    def test_failed_stop_does_not_cancel_rollback_or_clean_running_controller(self):
        with patch.object(lab, "cmd", side_effect=[
            subprocess.CompletedProcess([], 1, "", ""),
            subprocess.CompletedProcess([], 0, "active\n", ""),
        ]), patch.object(lab, "cleanup") as cleanup:
            with self.assertRaises(lab.PreflightError):
                lab.stop_and_cleanup(Path("/unused"), "flightwall-on-demand-test")
            cleanup.assert_not_called()

    def test_main_order_and_start_failure_cleanup(self):
        from contextlib import ExitStack
        from types import SimpleNamespace
        for failed in (False, True):
            with self.subTest(failed=failed), tempfile.TemporaryDirectory() as d:
                base = Path(d)
                config = base / "config"
                config.mkdir()
                original = "original-test-container"
                (config / "token").write_text("A" * 43)
                (config / "token").chmod(0o600)
                for name in ("server.pem", "server.key", "ca.pem"):
                    (config / name).write_text("invented")
                (config / "config.json").write_text(json.dumps({
                    "display_id": "00000000-0000-4000-8000-000000000000",
                    "token_file": "/lab/token", "tls_cert": "/lab/server.pem",
                    "tls_key": "/lab/server.key", "device_source": "10.0.0.2",
                    "device_bind": "10.0.0.1", "control_bind": "192.168.0.10",
                    "device_port": 18080, "control_port": 18081,
                }))
                root = base / "stage"
                root.mkdir()
                root.chmod(0o700)
                ident = "0123456789abcdef"
                unit = "flightwall-on-demand-" + ident
                table = "flightwall_lab_" + ident
                events = []
                table_set = set()
                containers = {original}
                def fake_cmd(*a, **kw):
                    events.append(a)
                    data = ""
                    if a[:2] == ("docker", "inspect"):
                        data = json.dumps([{
                            "State": {"Running": False}, "HostConfig": {"NetworkMode": "host"},
                            "Mounts": [{"Source": str(config), "Destination": "/lab"}],
                            "Image": "test-image",
                        }])
                    elif a[:4] == ("ip", "-j", "-4", "addr"):
                        data = json.dumps([
                            {"ifname": "wlan0", "flags": ["UP"], "addr_info": [{"local": "10.0.0.1"}]},
                            {"ifname": "eth0", "flags": ["UP"], "addr_info": [{"local": "192.168.0.10"}]},
                        ])
                    elif a[:3] == ("docker", "run", "-d"):
                        containers.add(unit)
                    elif a[:3] == ("docker", "ps", "-a"):
                        data = "\n".join(containers)
                    elif a[:3] == ("docker", "rm", "-f"):
                        containers.remove(unit)
                    elif a[:3] == ("systemd-run", "--unit", unit):
                        if failed:
                            raise subprocess.CalledProcessError(1, a)
                        table_set.add(table)
                    elif a[:4] == (lab.NFT, "delete", "table", "ip"):
                        table_set.remove(a[4])
                    elif a[:2] == ("systemctl", "show"):
                        data = "inactive\n"
                    return subprocess.CompletedProcess(a, 0, data, "")
                argv = ["launcher", "--host", "test-gateway", "--existing-container", original,
                        "--config-dir", str(config), "--device", "10.0.0.2", "--listener", "10.0.0.1",
                        "--control", "192.168.0.10", "--interface", "wlan0"]
                with ExitStack() as stack:
                    for obj, attr, value in [
                        (lab.sys, "argv", argv), (lab.socket, "gethostname", lambda: "test-gateway"),
                        (lab.os, "geteuid", lambda: 0), (lab.socket, "socket", unittest.mock.MagicMock()),
                        (lab, "cmd", fake_cmd), (lab, "tables", lambda: table_set.copy()),
                        (lab, "discover_target", lambda: "93.184.216.34"),
                        (lab, "verify_status", lambda *a: None), (lab, "say", lambda *a: None),
                        (lab.time, "sleep", lambda *a: None), (lab.secrets, "token_hex", lambda _: ident),
                        (lab.tempfile, "mkdtemp", lambda **kw: str(root)),
                    ]:
                        stack.enter_context(patch.object(obj, attr, value))
                    if (config / "token").stat().st_uid == 0:
                        self.skipTest("requires an unprivileged test-file owner")
                    if failed:
                        with self.assertRaises(subprocess.CalledProcessError):
                            lab.main()
                    else:
                        lab.main()
                self.assertEqual(containers, {original})
                self.assertEqual(table_set, set())
                self.assertFalse(root.exists())
                arm = next(i for i, a in enumerate(events) if a[:3] == ("systemd-run", "--unit", unit+"-rollback"))
                bridge = next(i for i, a in enumerate(events) if a[:3] == ("docker", "run", "-d"))
                route = next(i for i, a in enumerate(events) if a[:3] == ("systemd-run", "--unit", unit))
                self.assertLess(arm, bridge)
                self.assertLess(bridge, route)
                self.assertIn(("systemctl", "stop", unit+"-rollback.timer"), events)

    def test_owner_write_private(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "secret"
            lab.owner_write(f, "invented")
            self.assertEqual(f.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                lab.owner_write(f, "replacement")
            self.assertEqual(f.read_text(), "invented")

if __name__ == "__main__":
    unittest.main()
