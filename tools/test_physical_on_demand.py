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
ha_spec = importlib.util.spec_from_file_location("ha_restart", Path(__file__).with_name("ha-restart-acceptance.py"))
ha_lab = importlib.util.module_from_spec(ha_spec)
ha_spec.loader.exec_module(ha_lab)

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
        for failed, automatic, recovery, multi, hostname, crash, controller, ha_restart, outage, soak in (
            (False,False,False,False,False,False,False,False,False,False),(True,False,False,False,False,False,False,False,False,False),
            (False,True,False,False,False,False,False,False,False,False),(True,True,False,False,False,False,False,False,False,False),
            (False,False,True,False,False,False,False,False,False,False),(True,False,True,False,False,False,False,False,False,False),
            (False,False,False,True,False,False,False,False,False,False),(True,False,False,True,False,False,False,False,False,False),
            (False,False,False,False,True,False,False,False,False,False),(True,False,False,False,True,False,False,False,False,False),
            (False,False,False,False,False,True,False,False,False,False),(True,False,False,False,False,True,False,False,False,False),
            (False,False,False,False,False,False,True,False,False,False),(True,False,False,False,False,False,True,False,False,False),
            (False,False,False,False,False,False,False,True,False,False),(True,False,False,False,False,False,False,True,False,False),
            (False,False,False,False,False,False,False,False,True,False),
            (True,False,False,False,False,False,False,False,True,False),
            (False,False,False,False,False,False,False,False,False,True),
            (True,False,False,False,False,False,False,False,False,True),
        ):
            with self.subTest(failed=failed, automatic=automatic, recovery=recovery, multi=multi, hostname=hostname, crash=crash, controller=controller, ha_restart=ha_restart), tempfile.TemporaryDirectory() as d:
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
                        # The staged public CA must satisfy the controller's
                        # strict reader, and the isolated image must receive
                        # the sibling module imported by bridge TLS.
                        self.assertEqual((root / 'ca.pem').stat().st_mode & 0o777, 0o444)
                        self.assertEqual((root / 'ca.pem').read_text(), 'invented')
                        self.assertIn(
                            f"type=bind,source={root / 'bridge' / 'flightwall_trust.py'},target=/app/flightwall_trust.py,readonly", a)
                        self.assertTrue((root / 'bridge' / 'flightwall_trust.py').is_file())
                        containers.add(unit)
                    elif a[:3] == ("docker", "ps", "-a"):
                        data = "\n".join(containers)
                    elif a[:3] == ("docker", "rm", "-f"):
                        containers.remove(unit)
                    elif a[:3] == ("systemd-run", "--unit", unit):
                        route_cfg = json.loads((root / "route.json").read_text())
                        scope_cfg = json.loads((root / "scope.json").read_text())
                        if hostname or crash or controller or ha_restart or outage or soak:
                            self.assertEqual(route_cfg["api_hostname"], lab.API_HOST)
                            self.assertNotIn("destinations", route_cfg)
                            self.assertEqual(scope_cfg["observer_targets"], ["1.1.1.1", "8.8.8.8"])
                        else:
                            self.assertNotIn("api_hostname", route_cfg)
                            self.assertIn("destinations", route_cfg)
                            self.assertNotIn("observer_targets", scope_cfg)
                        self.assertEqual(any(x.startswith("ExecStopPost=") for x in a), not controller)
                        self.assertEqual(scope_cfg.get("soak",False), soak)
                        self.assertIn(f"RuntimeMaxSec={1510 if soak else 310}s", a)
                        if controller:
                            self.assertIn("Restart=no", a)
                            self.assertIn("KillMode=control-group", a)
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
                if automatic:
                    argv.append("--automatic")
                if recovery:
                    argv.append("--recovery-test")
                if multi:
                    argv.append("--multi-test")
                if hostname:
                    argv.append("--hostname-test")
                if crash:
                    argv.append("--bridge-crash-test")
                if controller:
                    argv.append("--controller-crash-test")
                if ha_restart:
                    argv.append("--ha-restart-test")
                if outage:
                    argv.append("--control-outage-test")
                if soak:
                    argv.append("--soak-test")
                soak_check = unittest.mock.MagicMock()
                outage_check = unittest.mock.MagicMock()
                ha_restart_check = unittest.mock.MagicMock()
                rehearsal = unittest.mock.Mock(side_effect=lambda _: events.append(("rehearse",)))
                controller_test = unittest.mock.MagicMock()
                crash_test = unittest.mock.MagicMock()
                auto = unittest.mock.MagicMock()
                recover = unittest.mock.MagicMock()
                def post_cleanup(*args, strict=False):
                    self.assertEqual(strict, soak)
                    self.assertEqual(table_set, set())
                    self.assertEqual(containers, {original})
                    self.assertFalse(root.exists())
                    events.append(("post-cleanup",))
                with ExitStack() as stack:
                    for obj, attr, value in [
                        (lab.sys, "argv", argv), (lab.socket, "gethostname", lambda: "test-gateway"),
                        (lab.os, "geteuid", lambda: 0), (lab.socket, "socket", unittest.mock.MagicMock()),
                        (lab, "cmd", fake_cmd), (lab, "tables", lambda: table_set.copy()),
                        (lab, "discover_target", lambda: "93.184.216.34"),
                        (lab, "discover_targets", lambda: ("1.1.1.1","8.8.8.8")),
                        (lab, "verify_status", lambda *a: None), (lab, "say", lambda *a: None),
                        (lab, "automatic_test", auto), (lab, "recovery_test", recover),
                        (lab, "bridge_crash_test", crash_test), (lab, "controller_crash_test", controller_test),
                        (lab, "ha_restart_test", ha_restart_check),
                        (lab, "control_outage_test", outage_check),
                        (lab, "soak_test", soak_check),
                        (lab, "verify_local_control_route", lambda *a: None),
                        (lab, "rehearse_controller_crash", rehearsal),
                        (lab, "post_cleanup_recovery", post_cleanup), (lab, "observations", lambda *a: (False,{})),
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
                if automatic or recovery or multi or hostname or crash or controller or ha_restart or outage or soak:
                    self.assertLess(events.index((lab.NFT,"-c","-f","-")),arm)
                self.assertEqual(auto.call_count, int((automatic or multi or hostname) and not failed))
                self.assertEqual(recover.call_count, int(recovery and not failed))
                self.assertEqual(crash_test.call_count, int(crash and not failed))
                self.assertEqual(controller_test.call_count, int(controller and not failed))
                self.assertEqual(ha_restart_check.call_count, int(ha_restart and not failed))
                self.assertEqual(outage_check.call_count, int(outage and not failed))
                self.assertEqual(soak_check.call_count, int(soak and not failed))
                self.assertIn(f"--on-active={1590 if soak else 390}s",events[arm])
                self.assertEqual(events[bridge][-2:], ("--duration", "1560" if soak else "360"))
                if controller:
                    self.assertLess(events.index(("rehearse",)), arm)
                if controller or ha_restart or outage or soak:
                    self.assertLess(events.index(("systemctl", "is-active", unit+"-rollback.timer")), bridge)
                self.assertEqual(rehearsal.call_count, int(controller))
                self.assertEqual(events.count(("post-cleanup",)), int((recovery or multi or hostname or crash or controller or ha_restart or outage or soak) and not failed))
                self.assertIn(("systemctl", "stop", unit+"-rollback.timer"), events)

    @staticmethod
    def controller_states():
        alive = {
            "ActiveState": "active", "SubState": "running", "MainPID": "123",
            "ControlPID": "0", "ExecMainPID": "123", "ExecMainStartTimestampMonotonic": "123456",
            "ExecMainCode": "0", "ExecMainStatus": "0", "Result": "success",
            "Restart": "no", "NRestarts": "0", "KillMode": "control-group",
            "ExecStop": "", "ExecStopPost": "",
        }
        killed = {**alive, "ActiveState": "failed", "SubState": "failed", "MainPID": "0",
                  "ExecMainCode": "2", "ExecMainStatus": "9", "Result": "signal"}
        return alive, killed

    def test_controller_crash_state_policy_and_exact_death(self):
        alive, killed = self.controller_states()
        self.assertEqual(set(alive), set(lab.CONTROLLER_CRASH_PROPERTIES))
        self.assertTrue(lab.controller_crash_alive(alive))
        self.assertTrue(lab.controller_crash_killed(killed, alive))
        self.assertFalse(lab.controller_crash_killed(alive, alive))
        for k, v in [
            ("Restart", "always"), ("NRestarts", "1"), ("KillMode", "process"),
            ("ExecStop", "some command"), ("ExecStopPost", "some cleanup"),
            ("ExecMainPID", "124"), ("ControlPID", "125"), ("MainPID", "456"),
            ("ExecMainStartTimestampMonotonic", "9999"), ("ExecMainCode", "1"),
            ("ExecMainStatus", "15"), ("Result", "exit-code"), ("ActiveState", "inactive"),
        ]:
            with self.subTest(key=k):
                self.assertFalse(lab.controller_crash_killed({**killed, k: v}, alive))
                if k in ("Restart", "NRestarts", "KillMode", "ExecStop", "ExecStopPost",
                         "ExecMainPID", "ControlPID", "ActiveState"):
                    self.assertFalse(lab.controller_crash_alive({**alive, k: v}))

    def test_inert_crash_rehearsal_is_bounded_and_cleans_up(self):
        alive, killed = self.controller_states()
        ident = "0123456789abcdef"
        unit = "flightwall-crash-rehearsal-" + ident
        completed = subprocess.CompletedProcess([], 0, "inactive\n", "")
        for success in (True, False):
            with self.subTest(success=success), patch.object(lab, "cmd", return_value=completed) as command, patch.object(lab, "controller_crash_state", return_value=alive if success else killed), patch.object(lab, "wait_controller_killed") as wait, patch.object(lab, "say"):
                if success:
                    lab.rehearse_controller_crash(ident)
                    wait.assert_called_once_with(unit, alive)
                else:
                    with self.assertRaises(lab.PreflightError):
                        lab.rehearse_controller_crash(ident)
                    wait.assert_not_called()
                calls = [x.args for x in command.call_args_list]
                self.assertEqual(calls[0][:3], ("systemd-run", "--unit", unit))
                self.assertIn("RuntimeMaxSec=20s", calls[0])
                self.assertEqual(calls[0][-2:], ("/usr/bin/sleep", "20"))
                self.assertIn(("systemctl", "stop", unit), calls)
                self.assertIn(("systemctl", "reset-failed", unit), calls)
                self.assertEqual(sum(x[:2] == ("systemctl", "kill") for x in calls), int(success))

    def test_controller_crash_state_reads_only_expected_properties(self):
        alive, _ = self.controller_states()
        full = "\n".join(f"{k}={v}" for k, v in alive.items())
        for output, valid in [(full, True), (full + "\nOther=1", False),
                              (full + "\nMainPID=456", False), ("MainPID=123", False)]:
            with self.subTest(valid=valid), patch.object(lab, "cmd", return_value=subprocess.CompletedProcess([], 0, output, "")) as command:
                if valid:
                    self.assertEqual(lab.controller_crash_state("temporary"), alive)
                else:
                    with self.assertRaises(lab.PreflightError):
                        lab.controller_crash_state("temporary")
                self.assertEqual(command.call_args.args[:2], ("systemctl", "show"))
                self.assertEqual(command.call_args.args[-1], "temporary")
                self.assertEqual(command.call_args.kwargs["timeout"], 3)
                command.assert_called_once()

    def test_systemd_252_omitted_stop_hooks_verified_via_dbus(self):
        alive, killed = self.controller_states()
        for prefix in ("flightwall-crash-rehearsal-", "flightwall-on-demand-"):
            unit = prefix + "0123456789abcdef"
            path = "/org/freedesktop/systemd1/unit/" + prefix.replace("-", "_2d") + "0123456789abcdef_2eservice"
            for state in (alive, killed):
                for missing in (("ExecStop",), ("ExecStopPost",), ("ExecStop", "ExecStopPost")):
                    with self.subTest(unit=unit, state=state["ActiveState"], missing=missing):
                        output = "\n".join(f"{k}={v}" for k, v in state.items() if k not in missing)
                        results = [subprocess.CompletedProcess([], 0, output, "")]
                        results += [subprocess.CompletedProcess([], 0, "a(sasbttttuii) 0\n", "") for _ in missing]
                        with patch.object(lab, "cmd", side_effect=results) as command:
                            actual = lab.controller_crash_state(unit)
                            self.assertEqual(actual, state)
                            self.assertTrue(lab.controller_crash_alive(actual) if state == alive
                                            else lab.controller_crash_killed(actual, alive))
                            self.assertEqual(command.call_count, 1 + len(missing))
                            for key, call in zip(missing, command.call_args_list[1:]):
                                self.assertEqual(call.args, ("busctl", "get-property", "org.freedesktop.systemd1", path,
                                                             "org.freedesktop.systemd1.Service", key))
                                self.assertEqual(call.kwargs, {"timeout": 3, "check": False})

    def test_systemd_252_missing_stop_hooks_never_assumed_empty(self):
        alive, _ = self.controller_states()
        unit = "flightwall-on-demand-0123456789abcdef"
        output = "\n".join(f"{k}={v}" for k, v in alive.items() if k != "ExecStopPost")
        first = subprocess.CompletedProcess([], 0, output, "")
        for result in (
            subprocess.CompletedProcess([], 1, "a(sasbttttuii) 0", "error"),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, 'a(sasbttttuii) 1 "/usr/bin/true"', ""),
            subprocess.CompletedProcess([], 0, "s 0", ""),
            subprocess.CompletedProcess([], 0, "a(sasbttttuii) 0\nextra", ""),
        ):
            with self.subTest(result=result), patch.object(lab, "cmd", side_effect=[first, result]) as command:
                with self.assertRaisesRegex(lab.PreflightError, "empty stop-hook metadata not verified"):
                    lab.controller_crash_state(unit)
                self.assertEqual(command.call_count, 2)
        with patch.object(lab, "cmd", return_value=first) as command:
            with self.assertRaisesRegex(lab.PreflightError, "metadata scope"):
                lab.controller_crash_state("unrelated-service")
            command.assert_called_once()
        # An explicitly configured hook must not be hidden by a missing one.
        with patch.object(lab, "cmd", side_effect=[
            subprocess.CompletedProcess([], 0, output.replace("ExecStop=", "ExecStop=/usr/bin/true"), ""),
            subprocess.CompletedProcess([], 0, "a(sasbttttuii) 0", ""),
        ]):
            self.assertFalse(lab.controller_crash_alive(lab.controller_crash_state(unit)))

    def test_controller_crash_requires_same_bridge_and_active_message(self):
        receipt = {"epoch": "e", "revision": 1}
        valid = {**receipt, "desired_state": "message", "last_served_revision": 1, "remaining_seconds": 10}
        container = "a" * 64
        for status, process, passed in [
            (valid, (container, "true", "0", "0"), True),
            ({**valid, "revision": 2}, (container, "true", "0", "0"), False),
            ({**valid, "epoch": "new"}, (container, "true", "0", "0"), False),
            ({**valid, "remaining_seconds": 0}, (container, "true", "0", "0"), False),
            ({**valid, "desired_state": "idle"}, (container, "true", "0", "0"), False),
            ({**valid, "last_served_revision": None}, (container, "true", "0", "0"), False),
            (valid, (container, "false", "137", "0"), False),
            (valid, (container, "true", "0", "1"), False),
        ]:
            with self.subTest(status=status, process=process), patch.object(lab, "bridge_process_state", return_value=process), patch.object(lab, "bridge_request", return_value=status):
                if passed:
                    lab.controller_crash_bridge_guard({}, None, "token", "temporary", container, receipt)
                else:
                    with self.assertRaises(lab.PreflightError):
                        lab.controller_crash_bridge_guard({}, None, "token", "temporary", container, receipt)

    def test_ha_restart_requires_original_monotonic_message_deadline(self):
        original = {"desired_state": "message", "epoch": "same", "revision": 1, "remaining_seconds": 179.0}
        updated = {**original, "remaining_seconds": 150}
        lab.ha_restart_active(updated, original, 29)
        for changed in ({"epoch": "new"}, {"revision": 2}, {"desired_state": "idle"},
                        {"remaining_seconds": 179}, {"remaining_seconds": 20},
                        {"remaining_seconds": 0}, {"remaining_seconds": float("nan")},
                        {"remaining_seconds": True}):
            with self.subTest(changed=changed), self.assertRaises(lab.PreflightError):
                lab.ha_restart_active({**updated, **changed}, original, 29)

    def test_ha_restart_observer_never_mutates_and_requires_native_recovery(self):
        from contextlib import ExitStack
        container = ("a" * 64, "true", "0", "0")
        idle = {"epoch": "e", "desired_state": "idle", "revision": 0, "remaining_seconds": 0}
        message = {"epoch": "e", "desired_state": "message", "revision": 1,
                   "remaining_seconds": 179, "last_served_revision": 1}
        clear = {**idle, "revision": 2, "last_served_revision": 1}
        zero = {k: 0 for k in lab.COUNTER_NAMES}
        served = {**zero, "local_input": 6}
        for case in ("pass", "changed_epoch", "reset_deadline", "bad_clear", "native_failure"):
            with self.subTest(case=case), ExitStack() as stack:
                second = {**message, "remaining_seconds": 169}
                if case == "changed_epoch":
                    second["epoch"] = "new"
                if case == "reset_deadline":
                    second["remaining_seconds"] = 180
                final = {**clear, "revision": 3} if case == "bad_clear" else clear
                status = stack.enter_context(patch.object(lab, "bridge_request", side_effect=[idle, message, second, final]))
                native = stack.enter_context(patch.object(lab, "observe_native", side_effect=[(True, True), (case != "native_failure", case != "native_failure")]))
                mutate = stack.enter_context(patch.object(lab, "mutate"))
                stack.enter_context(patch.object(lab, "idle_status", return_value=idle))
                stack.enter_context(patch.object(lab, "check_resolved_scope"))
                stack.enter_context(patch.object(lab, "rollback_timer_guard"))
                stack.enter_context(patch.object(lab, "controller_pid", return_value="123"))
                stack.enter_context(patch.object(lab, "bridge_process_state", return_value=container))
                stack.enter_context(patch.object(lab, "wait_served"))
                stack.enter_context(patch.object(lab, "observations", side_effect=[(False, zero), (True, served), (True, served)]))
                stack.enter_context(patch.object(lab.time, "monotonic", side_effect=[0, 1, 11, 20]))
                stack.enter_context(patch.object(lab.time, "sleep"))
                stack.enter_context(patch.object(lab, "say"))
                if case == "pass":
                    lab.ha_restart_test({}, None, "token", "table", ("1.1.1.1",), "unit")
                    self.assertEqual(native.call_count, 2)
                else:
                    with self.assertRaises(lab.PreflightError):
                        lab.ha_restart_test({}, None, "token", "table", ("1.1.1.1",), "unit")
                mutate.assert_not_called()
                self.assertTrue(all(len(call.args) == 3 for call in status.call_args_list))

    def test_soak_lifetime_only_explicit_scoped_mode(self):
        self.assertEqual(lab.route_duration({}), 300)
        self.assertEqual(lab.route_duration({"soak":False}), 300)
        self.assertEqual(lab.route_duration({"soak":True,"observe":True,
                                             "observer_targets":["1.1.1.1"]}),1500)
        for scope in ({"soak":1},{"soak":"true"},{"soak":True},
                      {"soak":True,"observe":False,"observer_targets":["1.1.1.1"]}):
            with self.subTest(scope=scope), self.assertRaises(lab.PreflightError):
                lab.route_duration(scope)

    def test_distinct_soak_success_ignores_repeated_and_unmatched_markers(self):
        d, a, b = "10.0.0.2", "1.1.1.1", "8.8.8.8"
        posts = [(10,d,123,a,80), (11,d,456,b,80), (12,d,123,a,80)]
        good = (11,a,80,d,123)
        caps = {"posts":posts,"http_2xx":[good,good,(9,b,80,d,456),
                                           (15,b,80,d,123),(15,a,80,d,999)]}
        self.assertEqual(lab.distinct_success_flows(caps,d,(a,b)),1)
        caps["http_2xx"].append((12,b,80,d,456))
        self.assertEqual(lab.distinct_success_flows(caps,d,(a,b)),2)

    def test_soak_native_requires_distinct_success_and_no_error_markers(self):
        d, a = lab.DEVICE, "1.1.1.1"
        start = {"last_served_revision":4}
        before = {"native_to_api":0,"native_from_api":0,"local_input":0}
        after = {"native_to_api":10,"native_from_api":10,"local_input":0}
        for mode in ("pass","duplicate","error"):
            caps = {k:[] for k in lab.passive_filters(d)}
            caps["posts"] = [(10,d,123,a,80),(11,d,456,a,80)]
            caps["response_data"] = [(11,a,80,d,123),(12,a,80,d,456)]
            caps["http_2xx"] = [caps["response_data"][0],
                                caps["response_data"][0 if mode=="duplicate" else 1]]
            if mode=="error":
                caps["http_5xx"] = [caps["response_data"][1]]
            with self.subTest(mode=mode), patch.object(lab,"idle_status",return_value=start), patch.object(
                    lab,"observations",side_effect=[(False,before),(False,after)]), patch.object(
                    lab,"capture_window",return_value=caps), patch.object(lab.time,"sleep"), patch.object(lab,"say"):
                self.assertEqual(lab.observe_native({},None,"token","table",(a,),"SOAK",start,
                                                    seconds=55,min_success_flows=2),(True,mode=="pass"))

    def test_soak_scope_health_requires_stable_active_refresh(self):
        base = ["Controller API lookup: 2 public addresses; initial scope matches",
                "Local message diversion active",
                "Controller API lookup: 2 public addresses; initial scope matches"]
        for lines, final, ok in ((base,True,True),(base[:1],False,True),(base[:1],True,False),
                                (base+["API hostname scope unavailable; normal routing"],False,False),
                                (base+["Controller API lookup: 1 public addresses; initial scope changed"],True,False),
                                ([],False,False)):
            with patch.object(lab,"cmd",return_value=subprocess.CompletedProcess([],0,"\n".join(lines),"")):
                if ok:
                    lab.soak_scope_health("unit",final=final)
                else:
                    with self.assertRaises(lab.PreflightError):
                        lab.soak_scope_health("unit",final=final)

    def test_soak_message_status_enforces_deadline_and_served_revision(self):
        receipt={"epoch":"epoch","revision":1}
        status={**receipt,"desired_state":"message","last_served_revision":1,"remaining_seconds":60}
        lab.soak_active_status(status,receipt,100,101,75,115)
        for change in ({"last_served_revision":0},{"remaining_seconds":75},{"remaining_seconds":0},
                       {"remaining_seconds":float("nan")},{"remaining_seconds":True},{"epoch":"new"},
                       {"revision":2},{"desired_state":"idle"}):
            with self.subTest(change=change),self.assertRaises(lab.PreflightError):
                lab.soak_active_status({**status,**change},receipt,100,101,75,115)

    def test_soak_repeated_cycles_same_process_and_finite_failures(self):
        from contextlib import ExitStack
        unit = "flightwall-on-demand-0123456789abcdef"
        table = "flightwall_lab_0123456789abcdef"
        target = ("1.1.1.1",)
        for mode in ("pass","pad_idle","bad_baseline","missing_redirect","stale_delivery",
                     "reset_deadline","native_failure","early_expiry","late_expiry",
                     "changed_controller","changed_bridge","scope_lost","unknown_write",
                     "final_scope_lost","budget","wrong_scope"):
            with self.subTest(mode=mode), ExitStack() as stack:
                clock=[0]
                state={"epoch":"e","revision":0,"desired_state":"idle",
                       "remaining_seconds":0,"last_served_revision":None}
                deadline=[None]
                local=[0]
                writes=[]
                completed=[]
                mock=unittest.mock.Mock
                def sleep(n):
                    clock[0]+=n
                def get(*args):
                    if deadline[0] is not None:
                        early=20 if mode=="early_expiry" and state["revision"]==6 else 0
                        late=15 if mode=="late_expiry" and state["revision"]==6 else 0
                        if clock[0]>=deadline[0]-early+late:
                            state["revision"]+=1
                            state["desired_state"]="idle"
                            state["remaining_seconds"]=0
                            deadline[0]=None
                        else:
                            state["remaining_seconds"]=max(.01,deadline[0]-clock[0])
                    day=dict(state)
                    if mode=="reset_deadline" and state["desired_state"]=="message":
                        day["remaining_seconds"]=75
                    return day
                def mutation(c,ca,token,previous,method,**kw):
                    self.assertEqual(previous["epoch"],state["epoch"])
                    self.assertEqual(previous["revision"],state["revision"])
                    writes.append(method)
                    if mode=="unknown_write":
                        raise TimeoutError()
                    state["revision"]+=1
                    if method=="PUT":
                        deadline[0]=clock[0]+kw["ttl_seconds"]
                        state["desired_state"]="message"
                        state["remaining_seconds"]=kw["ttl_seconds"]
                    else:
                        deadline[0]=None
                        state["desired_state"]="idle"
                        state["remaining_seconds"]=0
                    return {"epoch":"e","revision":state["revision"]}
                def delivered(*args):
                    clock[0]+=4
                    if mode!="missing_redirect":
                        local[0]+=6
                    if mode!="stale_delivery":
                        state["last_served_revision"]=state["revision"]
                def obs(*args):
                    get()
                    return state["desired_state"]=="message",dict(native_to_api=0,native_from_api=0,local_input=local[0])
                def native(*args,**kw):
                    self.assertEqual(kw,{"seconds":55,"min_success_flows":2})
                    clock[0]+= 1 if mode=="pad_idle" else 62
                    completed.append(args[5])
                    if mode=="budget":
                        clock[0]+=1300
                    return (True,not(mode=="bad_baseline" or (mode=="native_failure" and len(completed)==2)))
                def idle_status(*args):
                    result=get()
                    self.assertEqual(result["desired_state"],"idle")
                    self.assertEqual(result["revision"],args[3]["revision"])
                    return result
                def scope(*args,**kw):
                    if mode=="scope_lost" and len(completed)>1 or mode=="final_scope_lost" and kw.get("final"):
                        raise lab.PreflightError("scope lost")
                for attr,value in {
                    "controller_pid":mock(side_effect=lambda *_:"124" if mode=="changed_controller" and writes else "123"),
                    "bridge_process_state":mock(side_effect=lambda *_:("b"*64 if mode=="changed_bridge" and writes else "a"*64,"true","0","0")),
                    "rollback_timer_guard":mock(),"check_resolved_scope":mock(),
                    "soak_scope_health":mock(side_effect=scope),"bridge_request":mock(side_effect=get),
                    "observe_native":mock(side_effect=native),"idle_status":mock(side_effect=idle_status),
                    "observations":mock(side_effect=obs),"wait_served":mock(side_effect=delivered),
                    "mutate":mock(side_effect=mutation),"say":mock(),
                }.items():
                    stack.enter_context(patch.object(lab,attr,value))
                stack.enter_context(patch.object(lab.time,"monotonic",side_effect=lambda:clock[0]))
                stack.enter_context(patch.object(lab.time,"sleep",side_effect=sleep))
                args=({},None,"token",table,target,lab.OLD if mode=="wrong_scope" else unit)
                if mode in ("pass","pad_idle"):
                    # Avoid hundreds of padded-idle mock calls in the accelerated case.
                    if mode=="pad_idle":
                        stack.enter_context(patch.object(lab,"SOAK_MIN_SECONDS",350))
                    lab.soak_test(*args)
                    self.assertEqual(writes,["PUT","DELETE","PUT","PUT","DELETE","PUT"]*3)
                    self.assertEqual(state["revision"],21)
                    self.assertGreaterEqual(clock[0],lab.SOAK_MIN_SECONDS)
                    self.assertGreaterEqual(len(completed),10)
                else:
                    with self.assertRaises(TimeoutError if mode=="unknown_write" else lab.PreflightError):
                        lab.soak_test(*args)
                    if mode in ("bad_baseline","wrong_scope","budget"):
                        self.assertEqual(writes,[])
                    if mode in ("unknown_write","missing_redirect","stale_delivery","reset_deadline",
                                "changed_controller","changed_bridge"):
                        self.assertEqual(writes,["PUT"])

    def test_control_outage_batch_exact_endpoint_and_kernel_timeout(self):
        table = "flightwall_lab_0123456789abcdef"
        batch = lab.control_outage_batch(table, "192.168.0.10", 18081)
        self.assertIn('type inet_service; flags timeout;', batch)
        self.assertIn('hook output priority 0; policy accept;', batch)
        self.assertIn('oifname "lo" ip daddr 192.168.0.10 tcp dport @fault_ports counter name fault_drops drop', batch)
        self.assertIn('18081 timeout 75s', batch)
        for args in (("other", "192.168.0.10", 18081, 75),
                     (table, "8.8.8.8", 18081, 75),
                     (table, "192.168.0.10", 22, 75),
                     (table, "192.168.0.10", 18081, 76)):
            with self.subTest(args=args), self.assertRaises(lab.PreflightError):
                lab.control_outage_batch(*args)

    def test_control_fault_evidence_requires_counter_and_timeout(self):
        for enabled, drops, raises in ((True, 3, True), (False, 3, True),
                                         (True, 2, True), (True, 3, False)):
            with self.subTest(enabled=enabled, drops=drops, raises=raises), patch.object(
                    lab, "control_outage_state", side_effect=[(True, 2), (enabled, drops)]), patch.object(
                    lab, "bridge_request", side_effect=TimeoutError if raises else None):
                if enabled and drops > 2 and raises:
                    lab.require_control_timeout({}, None, "token", "table")
                else:
                    with self.assertRaises(lab.PreflightError):
                        lab.require_control_timeout({}, None, "token", "table")

    def test_control_outage_state_and_local_route_validation(self):
        table = "flightwall_lab_0123456789abcdef"
        data = {"nftables": [{"set":{"name":"fault_ports","elem":[18081]}},
                             {"counter":{"name":"fault_drops","packets":4}}]}
        with patch.object(lab, "cmd", return_value=subprocess.CompletedProcess([], 0, json.dumps(data), "")):
            self.assertEqual(lab.control_outage_state(table), (True, 4))
        data["nftables"][0]["set"].pop("elem")
        with patch.object(lab, "cmd", return_value=subprocess.CompletedProcess([], 0, json.dumps(data), "")):
            self.assertEqual(lab.control_outage_state(table), (False, 4))
        for route in ({"type":"local","dev":"lo","dst":"192.168.0.10"},
                      {"type":"unicast","dev":"eth0","dst":"192.168.0.10"},
                      {"type":"local","dev":"lo","dst":"192.168.0.11"}):
            with patch.object(lab, "cmd", return_value=subprocess.CompletedProcess([], 0, json.dumps([route]), "")):
                if route["type"] == "local" and route["dst"].endswith(".10"):
                    lab.verify_local_control_route("192.168.0.10")
                else:
                    with self.assertRaises(lab.PreflightError):
                        lab.verify_local_control_route("192.168.0.10")

    def test_control_outage_recovery_requires_original_message_and_fresh_delivery(self):
        from contextlib import ExitStack
        table = "flightwall_lab_0123456789abcdef"
        unit = "flightwall-on-demand-0123456789abcdef"
        idle = {"epoch":"e","revision":0,"desired_state":"idle"}
        message = {"epoch":"e","revision":1,"desired_state":"message",
                   "last_served_revision":1,"remaining_seconds":210}
        cleared = {**idle,"revision":2}
        zero = dict(native_to_api=0,native_from_api=0,local_input=0)
        served = {**zero,"local_input":6}
        recovered = {**served,"native_to_api":24,"native_from_api":20}
        renewed = {**recovered,"local_input":12}
        for case in ("pass","bad_scope","bad_baseline","no_native","fault_early","fault_stuck",
                     "controller_changed","bridge_changed","reset_deadline","changed_revision",
                     "stale_delivery","no_redirect","bad_clear"):
            with self.subTest(case=case), ExitStack() as stack:
                clock = [0]
                calls = [0]
                def sleep(n):
                    clock[0] += n
                def request(*args):
                    calls[0] += 1
                    if calls[0] == 1:
                        return idle
                    if calls[0] == 2:
                        return message
                    status = {**message, "remaining_seconds":210-clock[0],
                              "contact_age_seconds":1 if clock[0] >= 77 else 100}
                    if case == "reset_deadline":
                        status["remaining_seconds"] = 210
                    if case == "changed_revision":
                        status["revision"] = 2
                    if case == "stale_delivery":
                        status["contact_age_seconds"] = 150
                    return status
                def capture(*args):
                    clock[0] += 35
                    return {"posts":[]}
                def outage_state(*args):
                    return (case == "fault_stuck" or (clock[0] < 75 and case != "fault_early"), 10)
                obs_count = [0]
                def obs(*args):
                    obs_count[0] += 1
                    if obs_count[0] == 1:
                        return False,zero
                    if obs_count[0] == 2:
                        return True,served
                    if obs_count[0] == 3:
                        return False,served
                    if obs_count[0] == 4:
                        return False,recovered
                    return True, recovered if case == "no_redirect" else renewed
                mock = unittest.mock.Mock
                command = mock()
                mutation = mock(side_effect=[message,cleared])
                for attr, value in {
                    "bridge_request":mock(side_effect=request),
                    "observe_native":mock(side_effect=[(True,case != "bad_baseline"), (True,case != "bad_clear")]),
                    "idle_status":mock(return_value=idle), "check_resolved_scope":mock(),
                    "rollback_timer_guard":mock(), "verify_local_control_route":mock(),
                    "controller_pid":mock(side_effect=lambda *_:"124" if case=="controller_changed" and clock[0]>0 else "123"),
                    "bridge_process_state":mock(side_effect=lambda *_:("b"*64 if case=="bridge_changed" and clock[0]>0 else "a"*64,"true","0","0")),
                    "wait_served":mock(), "observations":mock(side_effect=obs),
                    "require_control_timeout":mock(), "control_outage_state":mock(side_effect=outage_state),
                    "mutate":mutation,"cmd":command,"capture_window":mock(side_effect=capture),
                    "recovery_phase":mock(return_value={"posts":3,"response_data":3,"http_2xx":int(case!="no_native")}),
                    "say":mock(),"CONTROL":"192.168.0.10"
                }.items():
                    stack.enter_context(patch.object(lab,attr,value))
                stack.enter_context(patch.object(lab.time,"monotonic",side_effect=lambda:clock[0]))
                stack.enter_context(patch.object(lab.time,"sleep",side_effect=sleep))
                args = ({"control_port":18081},None,"token",table,("1.1.1.1",),lab.OLD if case=="bad_scope" else unit)
                if case == "pass":
                    lab.control_outage_test(*args)
                else:
                    with self.assertRaises(lab.PreflightError):
                        lab.control_outage_test(*args)
                if case in ("bad_scope","bad_baseline"):
                    command.assert_not_called()
                    mutation.assert_not_called()
                else:
                    command.assert_called_once()
                    self.assertIn("timeout 75s",command.call_args.kwargs["data"])
                    self.assertEqual(mutation.call_count,2 if case in ("pass","bad_clear") else 1)
                    self.assertEqual(mutation.call_args_list[0].args[4],"PUT")
                    if case in ("pass","bad_clear"):
                        self.assertEqual(mutation.call_args_list[1].args[4],"DELETE")

    def test_controller_crash_proves_kernel_expiry_before_cleanup(self):
        from contextlib import ExitStack
        container = "a" * 64
        unit = "flightwall-on-demand-0123456789abcdef"
        table = "flightwall_lab_0123456789abcdef"
        target = ("1.1.1.1", "8.8.8.8")
        alive, killed = self.controller_states()
        idle = {"epoch": "e", "revision": 0, "desired_state": "idle"}
        message = {"epoch": "e", "revision": 1, "desired_state": "message"}
        low = {"native_to_api": 10, "native_from_api": 10, "local_input": 0}
        diverted = {**low, "local_input": 6}
        native = {"native_to_api": 20, "native_from_api": 20, "local_input": 6}
        for case in ("pass", "wrong_scope", "no_timer", "hook_present", "bad_baseline",
                     "undelivered", "changed_controller", "inactive_before_kill", "no_redirect",
                     "not_killed", "already_expired", "lease_retained", "bridge_changed",
                     "controller_restarted", "outside_scope", "local_packets", "no_http", "ttl_expired"):
            with self.subTest(case=case), ExitStack() as stack:
                caps = {k: [] for k in lab.recovery_filters(lab.DEVICE)}
                if case == "outside_scope":
                    caps["posts"] = [(1, lab.DEVICE, 1234, "9.9.9.9", 80)]
                evidence = dict(posts=2, response_data=2, http_2xx=int(case != "no_http"))
                mock = unittest.mock.Mock
                command = mock()
                clock = [0]
                def sleep(n):
                    clock[0] += n
                def capture(*args):
                    clock[0] += 181 if case == "ttl_expired" else 55
                    return caps
                def bridge_guard(*args):
                    if case == "bridge_changed" and guard.call_count > 1:
                        raise lab.PreflightError("bridge changed")
                guard = mock(side_effect=bridge_guard)
                states = [
                    {**alive, "ExecStopPost": "cleanup"} if case == "hook_present" else alive,
                    {**alive, "ExecMainStartTimestampMonotonic": "999"} if case == "changed_controller" else alive,
                    killed, killed, alive if case == "controller_restarted" else killed,
                ]
                def state(*args):
                    if case == "not_killed" and state_mock.call_count >= 3:
                        return alive
                    return states[state_mock.call_count - 1]
                state_mock = mock(side_effect=state)
                timer = mock(side_effect=lab.PreflightError("timer not active") if case == "no_timer" else None)
                served = mock(side_effect=lab.PreflightError("undelivered") if case == "undelivered" else None)
                mutation = mock(return_value=message)
                for attr, value in {
                    "bridge_request": mock(return_value=idle),
                    "observe_native": mock(return_value=(True, case != "bad_baseline")),
                    "idle_status": mock(return_value=idle),
                    "check_resolved_scope": mock(),
                    "rollback_timer_guard": timer,
                    "controller_crash_state": state_mock,
                    "bridge_process_state": mock(return_value=(container, "true", "0", "0")),
                    "controller_crash_bridge_guard": guard,
                    "observations": mock(side_effect=[
                        (False, low), (case != "inactive_before_kill", low if case == "no_redirect" else diverted),
                        (case != "already_expired", diverted), (case == "lease_retained", diverted),
                        (False, {**native, "local_input": 7} if case == "local_packets" else native)]),
                    "mutate": mutation, "wait_served": served, "cmd": command,
                    "capture_window": mock(side_effect=capture),
                    "recovery_phase": mock(return_value=evidence), "say": mock(),
                }.items():
                    stack.enter_context(patch.object(lab, attr, value))
                stack.enter_context(patch.object(lab.time, "sleep", side_effect=sleep))
                stack.enter_context(patch.object(lab.time, "monotonic", side_effect=lambda: clock[0]))
                args = ({}, None, "test-token", table, target, lab.OLD if case == "wrong_scope" else unit)
                if case == "pass":
                    lab.controller_crash_test(*args)
                else:
                    with self.assertRaises(lab.PreflightError):
                        lab.controller_crash_test(*args)
                if case in ("wrong_scope", "no_timer", "hook_present", "bad_baseline",
                            "undelivered", "changed_controller", "inactive_before_kill", "no_redirect"):
                    command.assert_not_called()
                else:
                    command.assert_called_once_with("systemctl", "kill", "--kill-whom=all", "--signal=SIGKILL", unit, timeout=3)
                    mutation.assert_called_once()
                    self.assertEqual(mutation.call_args.args[4], "PUT")
                    self.assertEqual(mutation.call_args.kwargs["ttl_seconds"], 180)
                    self.assertEqual(served.call_count, 1)

    def test_crash_guard_requires_original_controller_and_killed_bridge(self):
        container = "a" * 64
        for pid, state in [
            ("123", (container, "false", "137", "0")),
            ("124", (container, "false", "137", "0")),
            ("123", (container, "true", "0", "1")),
            ("123", (container, "false", "0", "0")),
            ("123", ("b" * 64, "false", "137", "0")),
        ]:
            with self.subTest(pid=pid,state=state), patch.object(lab, "controller_pid", return_value=pid), patch.object(lab, "bridge_process_state", return_value=state):
                if pid == "123" and state == (container, "false", "137", "0"):
                    lab.crash_guard("temporary", "123", container)
                else:
                    with self.assertRaises(lab.PreflightError):
                        lab.crash_guard("temporary", "123", container)

    def test_bridge_process_metadata_validation(self):
        container = "a" * 64
        for output, valid in [
            (f"{container} true 0 0", True),
            (f"{container} false 137 0", True),
            ("original true 0 0", False),
            (f"{container} unexpected 0 0", False),
            (f"{container} false -1 0", False),
        ]:
            with self.subTest(output=output), patch.object(lab, "cmd", return_value=subprocess.CompletedProcess([], 0, output, "")):
                if valid:
                    self.assertEqual(lab.bridge_process_state("temporary"), tuple(output.split()))
                else:
                    with self.assertRaises(lab.PreflightError):
                        lab.bridge_process_state("temporary")

    def test_bridge_crash_requires_delivery_and_native_recovery_before_cleanup(self):
        from contextlib import ExitStack
        container = "a" * 64
        unit = "flightwall-on-demand-0123456789abcdef"
        table = "flightwall_lab_0123456789abcdef"
        target = ("1.1.1.1", "8.8.8.8")
        idle = {"epoch": "e", "revision": 0, "desired_state": "idle"}
        message = {"epoch": "e", "revision": 1, "desired_state": "message"}
        low = {"native_to_api": 10, "native_from_api": 10, "local_input": 0}
        diverted = {**low, "local_input": 6}
        native = {"native_to_api": 20, "native_from_api": 20, "local_input": 6}
        for case in ("pass", "bad_baseline", "wrong_scope", "undelivered", "inactive",
                     "no_redirect", "lease_retained", "controller_restarted", "no_http",
                     "outside_scope", "local_packets", "expired", "scope_changed"):
            with self.subTest(case=case), ExitStack() as stack:
                caps = {k: [] for k in lab.recovery_filters(lab.DEVICE)}
                if case == "outside_scope":
                    caps["posts"] = [(1, lab.DEVICE, 1234, "9.9.9.9", 80)]
                evidence = dict(posts=2, response_data=2, http_2xx=int(case != "no_http"))
                def fake_guard(*args):
                    if case == "controller_restarted":
                        raise lab.PreflightError("controller stopped")
                def revalidate(*args):
                    if case == "scope_changed" and check.call_count > 1:
                        raise lab.PreflightError("scope changed")
                mock = unittest.mock.Mock
                check = mock(side_effect=revalidate)
                command = mock()
                served = mock(side_effect=lab.PreflightError("undelivered") if case == "undelivered" else None)
                mutation = mock(return_value=message)
                for attr, value in {
                    "bridge_request": mock(side_effect=[idle, message]),
                    "observe_native": mock(return_value=(True, case != "bad_baseline")),
                    "idle_status": mock(return_value=idle),
                    "check_resolved_scope": check,
                    "controller_pid": mock(return_value="123"),
                    "bridge_process_state": mock(return_value=(container, "true", "0", "0")),
                    "crash_guard": mock(side_effect=fake_guard),
                    "observations": mock(side_effect=[
                        (False, low), (case != "inactive", low if case == "no_redirect" else diverted),
                        (case == "lease_retained", diverted),
                        (False, {**native, "local_input": 7} if case == "local_packets" else native)]),
                    "mutate": mutation, "wait_served": served, "cmd": command,
                    "capture_window": mock(return_value=caps),
                    "recovery_phase": mock(return_value=evidence), "say": mock(),
                }.items():
                    stack.enter_context(patch.object(lab, attr, value))
                stack.enter_context(patch.object(lab.time, "sleep"))
                stack.enter_context(patch.object(lab.time, "monotonic", side_effect=[0, 10, 181 if case == "expired" else 80]))
                args = ({}, None, "test-token", table, target, lab.OLD if case == "wrong_scope" else unit)
                if case == "pass":
                    lab.bridge_crash_test(*args)
                else:
                    with self.assertRaises(lab.PreflightError):
                        lab.bridge_crash_test(*args)
                if case in ("bad_baseline", "wrong_scope", "undelivered", "inactive", "no_redirect"):
                    command.assert_not_called()
                else:
                    command.assert_called_once_with("docker", "kill", "--signal=KILL", container, timeout=15)
                    mutation.assert_called_once()
                    self.assertEqual(mutation.call_args.args[4], "PUT")
                    self.assertEqual(mutation.call_args.kwargs["ttl_seconds"], 180)
                    self.assertEqual(served.call_count, 1)

    def test_hostname_diagnostics_do_not_replace_controller_config(self):
        from dataclasses import make_dataclass
        Config = make_dataclass("Config", ["api_hostname", "destinations"])
        cfg = Config(lab.API_HOST, ())
        diagnostic = lab.diagnostic_config(cfg, {"observe": True, "observer_targets": ["8.8.8.8", "1.1.1.1"]})
        self.assertEqual(cfg.destinations, ())
        self.assertEqual(diagnostic.destinations, ("1.1.1.1", "8.8.8.8"))
        with self.assertRaises(lab.PreflightError):
            lab.diagnostic_config(cfg, {"observe": False, "observer_targets": ["1.1.1.1"]})
        with self.assertRaises(lab.PreflightError):
            lab.diagnostic_config(cfg, {"observe": True, "observer_targets": ["10.0.0.1"]})
        fixed = Config(None, ("1.1.1.1",))
        self.assertIs(lab.diagnostic_config(fixed, {}), fixed)

    def test_hostname_lookup_reports_only_counts_not_addresses(self):
        with patch.object(lab, "say") as say:
            for results, label in [(("1.1.1.1",), "matches"), (("8.8.8.8",), "changed")]:
                resolve = unittest.mock.Mock(return_value=results)
                self.assertEqual(lab.hostname_lookup(lab.API_HOST, ("1.1.1.1",), resolve), results)
                resolve.assert_called_once_with(lab.API_HOST)
                self.assertEqual(say.call_args.args[0], f"Controller API lookup: 1 public addresses; initial scope {label}")

    def test_hostname_log_evidence_requires_active_lookup(self):
        lines = ["Controller API lookup: 2 public addresses; initial scope matches",
                 "Local message diversion active",
                 "Controller API lookup: 2 public addresses; initial scope matches",
                 "Normal flight routing restored for new connections",
                 "Controller API lookup: 2 public addresses; initial scope matches"]
        self.assertEqual(lab.hostname_log_evidence(lines), (3, 1, False))
        self.assertEqual(lab.hostname_log_evidence(lines[:2]), (1, 0, False))
        self.assertEqual(lab.hostname_log_evidence(lines + ["API hostname scope unavailable; normal routing"]), (3, 1, True))
        self.assertEqual(lab.hostname_log_evidence(lines + ["Controller API lookup: 1 public addresses; initial scope changed"]), (4, 1, True))

    def test_observer_only_scoped_forward_counters(self):
        from types import SimpleNamespace
        cfg = SimpleNamespace(destinations=("93.184.216.34",), device="10.0.0.2", interface="wlan0", listener="10.0.0.1", device_port=18080)
        batch = lab.observer_batch("flightwall_lab_0123456789abcdef", cfg)
        self.assertIn('iifname "wlan0" ip saddr 10.0.0.2 ip daddr 93.184.216.34 tcp dport 80 counter name native_to_api', batch)
        self.assertIn('oifname "wlan0" ip saddr 93.184.216.34 ip daddr 10.0.0.2 tcp sport 80 counter name native_from_api', batch)
        self.assertIn('iifname "wlan0" ip saddr 10.0.0.2 ip daddr 10.0.0.1 tcp dport 18080 ct status dnat counter name local_input', batch)
        for forbidden in ("dnat to", "snat", "drop", "redirect", "flush", "delete"):
            self.assertNotIn(forbidden, batch)
        cfg.destinations=("1.1.1.1","8.8.8.8")
        multi=lab.observer_batch("unused",cfg)
        self.assertIn("ip daddr { 1.1.1.1, 8.8.8.8 } tcp dport 80 counter name native_to_api",multi)
        self.assertIn("ip saddr { 1.1.1.1, 8.8.8.8 } ip daddr 10.0.0.2",multi)
        for invalid in ((),("192.168.0.1",),("224.0.0.1",),tuple(f"8.8.8.{i}" for i in range(1,10))):
            cfg.destinations=invalid
            with self.assertRaises(lab.PreflightError):
                lab.observer_batch("unused",cfg)

    def test_observations_parse_native_counters_and_active_set(self):
        for elems in ([], ["93.184.216.34"]):
            raw = {"nftables": [
                {"counter":{"name":"native_to_api","packets":5}},
                {"counter":{"name":"native_from_api","packets":8}},
                {"counter":{"name":"local_input","packets":0}},
                {"set":{"name":"active_targets","elem":elems}},
            ]}
            with patch.object(lab,"cmd",return_value=subprocess.CompletedProcess([],0,json.dumps(raw),"")):
                self.assertEqual(lab.observations("unused"),(bool(elems),{"native_to_api":5,"native_from_api":8,"local_input":0}))

    def test_correlate_native_requires_matching_endpoint_port_and_order(self):
        device, endpoint = "10.0.0.2", "93.184.216.34"
        captures = {k: [] for k in lab.passive_filters(device)}
        captures["posts"] = [(10,device,1234,endpoint,80),
                             (10,device,4321,"8.8.8.8",80)]
        good = (11,endpoint,80,device,1234)
        captures["response_data"] = [good, (9,endpoint,80,device,1234),
                                     (11,endpoint,80,device,9999),
                                     (11,"8.8.8.8",80,device,4321)]
        captures["http_2xx"] = [good]
        captures["http_5xx"] = [(9,endpoint,80,device,1234)]
        self.assertEqual(lab.correlate_native(captures,device,endpoint),
            {"posts":1,"response_data":1,"http_2xx":1,"http_3xx":0,"http_4xx":0,"http_5xx":0})

    def test_native_evidence_requires_both_directions_and_no_local_delivery(self):
        start = {"last_served_revision":4}
        def counters(out=5, inc=5, local=0):
            return {"native_to_api":out,"native_from_api":inc,"local_input":local}
        cases = [
            (False,counters(10,10),1,1,start,(True,True)),
            (False,counters(10,10),1,0,start,(True,False)),
            (False,counters(5,10),1,1,start,(False,False)),
            (False,counters(10,5),1,1,start,(False,False)),
            (False,counters(10,10),0,0,start,(False,False)),
            (False,counters(10,10,1),1,1,start,(False,False)),
            (False,counters(10,10),1,1,{"last_served_revision":5},(False,False)),
            (True,counters(10,10),1,1,start,(False,False)),
        ]
        for active,after,responses,success,finish,expected in cases:
            evidence = dict(posts=1,response_data=responses,http_2xx=success,http_3xx=0,http_4xx=0,http_5xx=0)
            with self.subTest(after=after,responses=responses,success=success,active=active), patch.object(lab.time,"sleep"), patch.object(lab,"say"), patch.object(lab,"idle_status",side_effect=[start,finish]), patch.object(lab,"observations",side_effect=[(False,counters()),(active,after)]), patch.object(lab,"capture_window") as capture, patch.object(lab,"correlate_native",return_value=evidence):
                self.assertEqual(lab.observe_native({},None,"invented","unused","93.184.216.34","TEST",{}),expected)
                self.assertEqual(capture.call_args.args[1],35)

    def test_delivery_can_arrive_after_previous_20_second_deadline(self):
        for delivered in (True,False):
            clock = [0]
            receipt = {"epoch":"test-epoch","revision":1}
            def status(*args):
                return {**receipt,"desired_state":"message","last_served_revision":1 if delivered and clock[0]>=25 else None}
            before = dict(native_to_api=5,native_from_api=5,local_input=0)
            after = dict(native_to_api=5,native_from_api=5,local_input=7 if delivered else 0)
            with self.subTest(delivered=delivered), patch.object(lab.time,"monotonic",side_effect=lambda:clock[0]), patch.object(lab.time,"sleep",side_effect=lambda n:clock.__setitem__(0,clock[0]+n)), patch.object(lab,"bridge_request",side_effect=status), patch.object(lab,"observations",return_value=(True,after)), patch.object(lab,"say") as say:
                if delivered:
                    lab.wait_served({},None,"invented",receipt,"unused",before,45)
                    self.assertEqual(clock[0],25)
                else:
                    with self.assertRaises(lab.PreflightError):
                        lab.wait_served({},None,"invented",receipt,"unused",before,45)
                    self.assertEqual(clock[0],45)
                report="\n".join(call.args[0] for call in say.call_args_list)
                self.assertIn(f"Delivery-window redirected INPUT packets: {after['local_input']}",report)

    def test_mutate_optimistic_revision_and_explicit_short_ttl(self):
        base = {"epoch":"00000000-0000-4000-8000-000000000000","revision":4}
        receipt = {"epoch":base["epoch"],"revision":5}
        with patch.object(lab,"bridge_request",return_value=receipt) as req:
            self.assertEqual(lab.mutate({},None,"invented",base,"PUT",line1="TEST",ttl_seconds=25),receipt)
            self.assertEqual(req.call_args.args[4]["expected_revision"],4)
            self.assertEqual(req.call_args.args[4]["ttl_seconds"],25)
            self.assertIn("operation_id",req.call_args.args[4])
        with patch.object(lab,"bridge_request",return_value=base):
            with self.assertRaises(lab.PreflightError):
                lab.mutate({},None,"invented",base,"DELETE")

    def test_automatic_sequence_uses_two_messages_and_three_idle_windows(self):
        def state(revision, mode="idle"):
            return {"epoch":"test-epoch","revision":revision,"desired_state":mode}
        s0, s1, s2, s3, s4 = state(0),state(1,"message"),state(2),state(3,"message"),state(4)
        # API GET initial, before clear, expiry observed. Other status
        # calls are represented by the idle_status and wait_served mocks.
        with patch.object(lab,"bridge_request",side_effect=[s0,s1,s4]), patch.object(lab,"idle_status",side_effect=[s0,s2]), patch.object(lab,"mutate",side_effect=[s1,s2,s3]) as change, patch.object(lab,"wait_served") as served, patch.object(lab,"observe_native",return_value=(True,True)) as native, patch.object(lab,"observations",return_value=(False,{})), patch.object(lab.time,"sleep") as sleep, patch.object(lab,"say"):
            lab.automatic_test({},None,"invented","unused","93.184.216.34")
        self.assertEqual([call.args[4] for call in change.call_args_list],["PUT","DELETE","PUT"])
        self.assertEqual(change.call_args_list[0].kwargs["ttl_seconds"],60)
        self.assertEqual(change.call_args_list[2].kwargs["ttl_seconds"],45)
        self.assertEqual(served.call_count,2)
        self.assertEqual([call.args[-1] for call in served.call_args_list],[45,40])
        sleep.assert_called_once_with(10)
        self.assertEqual([call.args[5] for call in native.call_args_list],["BASELINE","AFTER EXPLICIT CLEAR","AFTER AUTOMATIC EXPIRY"])

    def test_automatic_does_not_send_second_message_after_inconclusive_clear(self):
        from contextlib import ExitStack
        s0 = {"revision":0,"epoch":"e","desired_state":"idle"}
        s1 = {"revision":1,"epoch":"e","desired_state":"message"}
        s2 = {"revision":2,"epoch":"e","desired_state":"idle"}
        with ExitStack() as stack:
            for obj, name, mock in [
                (lab, "bridge_request", unittest.mock.Mock(side_effect=[s0,s1])),
                (lab, "idle_status", unittest.mock.Mock(return_value=s0)),
                (lab, "observe_native", unittest.mock.Mock(side_effect=[(True,True),(False,False)])),
                (lab, "observations", unittest.mock.Mock(return_value=(False,{}))),
                (lab, "wait_served", unittest.mock.Mock()),
                (lab, "mutate", unittest.mock.Mock(side_effect=[s1,s2])),
                (lab, "say", unittest.mock.Mock()),
                (lab.time, "sleep", unittest.mock.Mock()),
            ]:
                stack.enter_context(patch.object(obj,name,mock))
            with self.assertRaisesRegex(lab.PreflightError,"expiry test deferred"):
                lab.automatic_test({},None,"invented","unused","93.184.216.34")
            self.assertEqual([x.args[4] for x in lab.mutate.call_args_list],["PUT","DELETE"])

    def test_recovery_phase_counts_alternate_destinations_and_connection_flags(self):
        device,target,other = "10.0.0.2","93.184.216.34","8.8.8.8"
        filters=lab.recovery_filters(device)
        self.assertIn("host 10.0.0.2 and tcp port 80",filters["tcp80"])
        self.assertIn("host 10.0.0.2 and tcp port 443",filters["tcp443"])
        self.assertIn("0x01",filters["fin"])
        self.assertIn("0x04",filters["rst"])
        caps={name:[] for name in filters}
        old=(9,device,1234,target,80)
        new=(12,device,2345,other,80)
        reply=(13,other,80,device,2345)
        caps["posts"]=[old,new]
        caps["tcp80"]=[old,new,reply]
        caps["syn"]=[new]
        caps["fin"]=[reply]
        caps["tcp443"]=[(15,device,3456,other,443)]
        caps["response_data"]=[reply]
        caps["http_2xx"]=[reply]
        with patch.object(lab,"say") as say:
            result=lab.recovery_phase(caps,device,target,10,20,"TEST")
        report="\n".join(x.args[0] for x in say.call_args_list)
        self.assertEqual(result["posts"],0)
        self.assertIn("Flight POST packets to other destinations: 1",report)
        self.assertIn("Outbound TCP80 packets to enrolled API target: 0",report)
        self.assertIn("TCP80 FIN packets: 1",report)
        self.assertIn("TCP443 packets, both directions: 1",report)
        for secret in (device,target,other,"2345"):
            self.assertNotIn(secret,report)

    def test_recovery_single_message_and_bounded_observation(self):
        from concurrent.futures import Future
        from contextlib import ExitStack
        device,target="10.0.0.2","93.184.216.34"
        s0={"epoch":"e","revision":0,"desired_state":"idle"}
        s1={"epoch":"e","revision":1,"desired_state":"message","last_served_revision":1}
        s2={"epoch":"e","revision":2,"desired_state":"idle","last_served_revision":1}
        caps={name:[] for name in lab.recovery_filters(device)}
        post=(40,device,1234,target,80)
        reply=(41,target,80,device,1234)
        for name, value in [("posts",[post]),("tcp80",[post,reply]),("response_data",[reply]),("http_2xx",[reply])]:
            caps[name]=value
        future=Future()
        future.set_result(caps)
        pool=unittest.mock.Mock()
        pool.submit.return_value=future
        clock=[0]
        def sleep(seconds):
            clock[0]+=seconds
        def delivered(*_):
            clock[0]+=9
        before={"native_to_api":1,"native_from_api":1,"local_input":0}
        after={"native_to_api":1,"native_from_api":1,"local_input":6}
        idle_after={"native_to_api":12,"native_from_api":13,"local_input":6}
        for resumed in (False,True):
            clock[0]=0
            pool.reset_mock()
            with ExitStack() as stack:
                patches=[
                    (lab,"bridge_request",unittest.mock.Mock(side_effect=[s0,s1])),
                    (lab,"observe_native",unittest.mock.Mock(return_value=(True,True))),
                    (lab,"idle_status",unittest.mock.Mock(side_effect=[s0,s2,s2])),
                    (lab,"mutate",unittest.mock.Mock(side_effect=[s1,s2])),
                    (lab,"wait_served",unittest.mock.Mock(side_effect=delivered)),
                    (lab,"observations",unittest.mock.Mock(side_effect=[(False,before),(False,after),(False,idle_after if resumed else after)])),
                    (lab,"ThreadPoolExecutor",unittest.mock.Mock(return_value=pool)),
                    (lab.time,"time",unittest.mock.Mock(side_effect=[0,2,11,21,28,150])),
                    (lab.time,"monotonic",unittest.mock.Mock(side_effect=lambda:clock[0])),
                    (lab.time,"sleep",unittest.mock.Mock(side_effect=sleep)),
                    (lab,"say",unittest.mock.Mock()),
                ]
                for obj,name,mock in patches:
                    stack.enter_context(patch.object(obj,name,mock))
                lab.recovery_test({},None,"invented","unused",target)
                self.assertEqual([x.args[4] for x in lab.mutate.call_args_list],["PUT","DELETE"])
                self.assertEqual(lab.mutate.call_args_list[0].kwargs["line1"],"RECOVERY TEST")
                self.assertEqual(pool.submit.call_args.args[-1],150)
                pool.shutdown.assert_called_once_with(wait=False,cancel_futures=True)
                report="\n".join(x.args[0] for x in lab.say.call_args_list)
                self.assertIn("IDLE RECOVERY ROUTING: "+("PASS" if resumed else "INCONCLUSIVE"),report)

    def test_post_cleanup_refuses_existing_test_table(self):
        with patch.object(lab,"tables",return_value={"flightwall_lab_other"}), patch.object(lab,"capture_window") as capture, patch.object(lab,"say"):
            with self.assertRaises(lab.PreflightError):
                lab.post_cleanup_recovery("93.184.216.34")
            capture.assert_not_called()

    def test_strict_soak_post_cleanup_requires_clean_correlated_flows(self):
        d, a = lab.DEVICE, "1.1.1.1"
        for mode in ("pass", "duplicate", "error", "outside", "new_table", "scope_change"):
            caps = {k: [] for k in lab.recovery_filters(d)}
            caps["posts"] = [(10,d,123,a,80),(11,d,456,a,80)]
            caps["response_data"] = [(11,a,80,d,123),(12,a,80,d,456)]
            caps["http_2xx"] = [caps["response_data"][0],
                                caps["response_data"][0 if mode == "duplicate" else 1]]
            if mode == "error":
                caps["http_4xx"] = [caps["response_data"][1]]
            if mode == "outside":
                caps["posts"].append((13,d,789,"8.8.8.8",80))
            scopes = [set(), {"flightwall_lab_other"} if mode == "new_table" else set()]
            with self.subTest(mode=mode), patch.object(lab,"tables",side_effect=scopes), patch.object(
                    lab,"capture_window",return_value=caps), patch.object(lab.time,"time",side_effect=[1,20]), patch.object(
                    lab,"check_resolved_scope",side_effect=lab.PreflightError("changed") if mode=="scope_change" else None), patch.object(lab,"say"):
                if mode == "pass":
                    lab.post_cleanup_recovery((a,), strict=True)
                else:
                    with self.assertRaises(lab.PreflightError):
                        lab.post_cleanup_recovery((a,), strict=True)

    def test_resolution_deduplicates_and_rejects_private_addresses(self):
        for output, expected in [
            ("8.8.8.8 STREAM api.theflightwall.com\n8.8.8.8 DGRAM\n1.1.1.1 STREAM\n",("1.1.1.1","8.8.8.8")),
            ("10.0.0.1 STREAM\n",None),
            ("",None),
            ("8.8.8.8 UNKNOWN\n",None),
        ]:
            with self.subTest(output=output), patch.object(lab,"cmd",return_value=subprocess.CompletedProcess([],0,output,"")) as cmd:
                if expected is None:
                    with self.assertRaises(lab.PreflightError):
                        lab.resolve_api_ipv4()
                else:
                    self.assertEqual(lab.resolve_api_ipv4(),expected)
                self.assertEqual(cmd.call_args.args,("getent","ahostsv4","api.theflightwall.com"))

    def test_discovery_requires_observed_destinations_in_stable_dns_snapshot(self):
        device="10.0.0.2"
        targets=("1.1.1.1","8.8.8.8")
        cases=[
            (targets,targets,targets,True),
            (targets,targets,("1.1.1.1","9.9.9.9"),False),
            (targets,("1.1.1.1",),targets,False),
            (targets,targets,("1.1.1.1",),True),
        ]
        for first,second,observed,passed in cases:
            caps={k: [] for k in lab.passive_filters(device)}
            # Even one observed destination can match two distinct verified flows.
            posts=[(10+i,device,1234+i,observed[i%len(observed)],80) for i in range(2)]
            caps["posts"]=posts
            caps["syn"]=[(p[0]-.1,*p[1:]) for p in posts]
            caps["response_data"]=[(p[0]+.1,p[3],80,device,p[2]) for p in posts]
            with self.subTest(observed=observed,resolution=second), patch.object(lab,"resolve_api_ipv4",side_effect=[first,second]), patch.object(lab,"capture_window",return_value=caps), patch.object(lab,"verify_passive_filters"), patch.object(lab,"say"):
                if passed:
                    self.assertEqual(lab.discover_targets(),first)
                else:
                    with self.assertRaises(lab.PreflightError):
                        lab.discover_targets()

    def test_discovery_rejects_repeated_post_without_distinct_connection(self):
        device="10.0.0.2"
        targets=("1.1.1.1","8.8.8.8")
        caps={k:[] for k in lab.passive_filters(device)}
        post=(10,device,1234,targets[0],80)
        caps["posts"]=[post,post]
        caps["syn"]=[(9,*post[1:])]
        caps["response_data"]=[(11,targets[0],80,device,1234)]
        with patch.object(lab,"resolve_api_ipv4",return_value=targets), patch.object(lab,"capture_window",return_value=caps), patch.object(lab,"verify_passive_filters"), patch.object(lab,"say"):
            with self.assertRaises(lab.PreflightError):
                lab.discover_targets()

    def test_correlates_multiple_endpoints_without_confusing_equal_client_ports(self):
        device="10.0.0.2"
        targets=("1.1.1.1","8.8.8.8")
        caps={k:[] for k in lab.passive_filters(device)}
        caps["posts"]=[(10,device,1234,targets[0],80),(20,device,1234,targets[1],80)]
        caps["response_data"]=[(11,targets[0],80,device,1234),
                              (19,targets[1],80,device,1234),
                              (21,targets[1],80,device,1234)]
        caps["http_2xx"]=[caps["response_data"][0]]
        caps["http_5xx"]=[caps["response_data"][2]]
        self.assertEqual(lab.correlate_native(caps,device,targets),
            {"posts":2,"response_data":2,"http_2xx":1,"http_3xx":0,"http_4xx":0,"http_5xx":1})

    def test_current_resolution_must_match_initial_scope_before_activation(self):
        targets=("1.1.1.1","8.8.8.8")
        with patch.object(lab,"resolve_api_ipv4",return_value=targets), patch.object(lab,"say"):
            lab.check_resolved_scope(targets)
        with patch.object(lab,"resolve_api_ipv4",return_value=("9.9.9.9",)), patch.object(lab,"say"):
            with self.assertRaises(lab.PreflightError):
                lab.check_resolved_scope(targets)

    def test_native_observation_reports_and_rejects_outside_scope(self):
        device="10.0.0.2"
        targets=("1.1.1.1","8.8.8.8")
        caps={k:[] for k in lab.passive_filters(device)}
        caps["posts"]=[(10,device,1234,targets[0],80),(11,device,2345,"9.9.9.9",80)]
        caps["response_data"]=[(12,targets[0],80,device,1234)]
        caps["http_2xx"]=caps["response_data"]
        base={"native_to_api":0,"native_from_api":0,"local_input":0}
        after={"native_to_api":5,"native_from_api":5,"local_input":0}
        with patch.object(lab,"capture_window",return_value=caps), patch.object(lab,"idle_status",return_value={"last_served_revision":1}), patch.object(lab,"observations",side_effect=[(False,base),(False,after)]), patch.object(lab.time,"sleep"), patch.object(lab,"say") as say:
            with self.assertRaisesRegex(lab.PreflightError,"outside verified scope"):
                lab.observe_native({},None,"invented","unused",targets,"TEST",{})
            report="\n".join(x.args[0] for x in say.call_args_list)
            self.assertIn("Distinct observed flight destinations outside scope: 1",report)
            self.assertNotIn("9.9.9.9",report)

    def test_passive_filters_scoped_and_status_classes(self):
        filters = lab.passive_filters("10.0.0.2")
        self.assertEqual(set(filters), {"posts", "syn", "response_data", "http",
                                        "http_2xx", "http_3xx", "http_4xx", "http_5xx"})
        self.assertIn("src host 10.0.0.2 and tcp dst port 80", filters["posts"])
        self.assertIn("0x504f5354", filters["posts"])
        self.assertIn("(tcp[13] & 0x12) = 0x02", filters["syn"])
        for name in ("response_data", "http", "http_2xx", "http_3xx", "http_4xx", "http_5xx"):
            self.assertIn("dst host 10.0.0.2 and tcp src port 80", filters[name])
        for digit in "2345":
            self.assertIn(f"0x{ord(digit):02x}", filters[f"http_{digit}xx"])

    def test_passive_capture_metadata_timeout_no_files_or_packet_dumps(self):
        raw = b"123.000001 IP 10.0.0.2.1234 > 93.184.216.34.80: tcp 123\n"
        with patch.object(lab,"cmd",side_effect=subprocess.TimeoutExpired("tcpdump",55,output=raw)) as run:
            name, packets = lab.passive_capture(("posts","test filter"))
        self.assertEqual(name,"posts")
        self.assertEqual(packets,[(123.000001,"10.0.0.2",1234,"93.184.216.34",80)])
        for forbidden in ("-A", "-X", "-w"):
            self.assertNotIn(forbidden,run.call_args.args)
        self.assertIn("-p",run.call_args.args)

    def test_passive_summary_anonymizes_endpoint_and_detects_reuse_and_status(self):
        device, endpoint = "10.0.0.2", "93.184.216.34"
        caps = {k: [] for k in lab.passive_filters(device)}
        caps["posts"] = [(0,device,1234,endpoint,80),(10,device,1234,endpoint,80),
                         (20,device,2345,endpoint,80)]
        caps["syn"] = [(-.1,device,1234,endpoint,80),
                       (19,device,2345,endpoint,80)]
        reply = (11,endpoint,80,device,1234)
        caps["response_data"] = [reply]
        caps["http"] = [reply]
        caps["http_2xx"] = [reply]
        with patch.object(lab,"say") as say:
            lab.passive_summary(caps,device)
        text = "\n".join(c.args[0] for c in say.call_args_list)
        self.assertIn("Distinct public destinations for matching POSTs: 1",text)
        self.assertIn("Distinct client TCP ports: 2",text)
        self.assertIn("Repeated POST pairs on same port without intervening SYN: 1",text)
        self.assertIn("10.0/10.0/10.0",text)
        self.assertIn("HTTP classes 2xx/3xx/4xx/5xx: 1/0/0/0",text)
        self.assertNotIn(endpoint,text)
        self.assertNotIn(device,text)
        self.assertNotIn("1234",text)

    def test_passive_mode_never_starts_bridge_or_routing(self):
        args = ["launcher","--host","test-gateway","--existing-container","unused",
                "--config-dir","/unused","--device","10.0.0.2","--listener","10.0.0.1",
                "--control","192.168.0.10","--interface","wlan0","--passive-only"]
        with patch.object(lab.sys,"argv",args), patch.object(lab.socket,"gethostname",return_value="test-gateway"), patch.object(lab.os,"geteuid",return_value=0), patch.object(lab,"passive_only") as passive, patch.object(lab,"cmd") as run:
            lab.main()
        passive.assert_called_once_with()
        run.assert_not_called()

    def test_owner_write_private(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "secret"
            lab.owner_write(f, "invented")
            self.assertEqual(f.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(FileExistsError):
                lab.owner_write(f, "replacement")
            self.assertEqual(f.read_text(), "invented")

class HARestartHelperTests(unittest.TestCase):
    def container(self, config):
        return {"Id": "a" * 64, "Name": "/daylight-ha-test", "Image": "sha256:test",
                "State": {"Running": True, "Pid": 123, "StartedAt": "original"},
                "Mounts": [{"Source": str(config), "Destination": "/config", "Type": "bind"}],
                "HostConfig": {"NetworkMode": "host"}}

    def test_restart_scope_exact_name_id_and_bind_mount(self):
        config = Path("/tmp/daylight-ha-test/config")
        original = self.container(config)
        with patch.object(ha_lab, "docker", return_value=json.dumps([original])) as command:
            self.assertEqual(ha_lab.inspect_container(config, original["Id"]), original)
            command.assert_called_once_with("inspect", "--type", "container", original["Id"])
        for changed in ({"Id": "b" * 64}, {"Name": "/homeassistant"},
                        {"Mounts": [{"Source": "/production/config", "Destination": "/config", "Type": "bind"}]},
                        {"State": {**original["State"], "Running": False}}):
            with self.subTest(changed=changed), patch.object(ha_lab, "docker", return_value=json.dumps([{**original, **changed}])):
                with self.assertRaises(ha_lab.AcceptanceError):
                    ha_lab.inspect_container(config, original["Id"])

    def test_loopback_listener_must_belong_to_test_container(self):
        container = self.container(Path("/tmp/daylight-ha-test/config"))
        for rows, valid in (("LISTEN 0 128 0.0.0.0:8124 0.0.0.0:* users:((\"python\",pid=123,fd=4))", True),
                            ("LISTEN 0 128 0.0.0.0:8124 0.0.0.0:* users:((\"python\",pid=456,fd=4))", False),
                            ("LISTEN 0 128 0.0.0.0:8124 0.0.0.0:*", False)):
            with self.subTest(rows=rows), patch.object(ha_lab.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, rows, "")), patch.object(ha_lab, "docker", return_value="PID\n123\n"):
                if valid:
                    ha_lab.verify_local_listener(container)
                else:
                    with self.assertRaises(ha_lab.AcceptanceError):
                        ha_lab.verify_local_listener(container)
        mapped = {**container, "HostConfig": {"NetworkMode": "bridge"},
                  "NetworkSettings": {"Ports": {"8123/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8124"}]}}}
        ha_lab.verify_local_listener(mapped)
        mapped["NetworkSettings"]["Ports"]["8123/tcp"][0]["HostPort"] = "8123"
        with self.assertRaises(ha_lab.AcceptanceError):
            ha_lab.verify_local_listener(mapped)

    def test_matching_enrollment_only(self):
        display = "00000000-0000-4000-8000-000000000000"
        entry = "a" * 26
        device = "b" * 32
        endpoint = "https://192.168.0.231:18081"
        registries = {"core.config_entries": [{"domain": ha_lab.DOMAIN, "entry_id": entry,
                                               "data": {"endpoint": endpoint, "display_id": display}}],
                      "core.device_registry": [{"id": device, "identifiers": [[ha_lab.DOMAIN, display]],
                                                "config_entries": [entry]}],
                      "core.entity_registry": [{"platform": ha_lab.DOMAIN, "config_entry_id": entry,
                                               "unique_id": display + "_desired_state", "entity_id": "sensor.lab_state"}]}
        with patch.object(ha_lab, "load_registry", side_effect=lambda config, name, key: registries[name]):
            self.assertEqual(ha_lab.enrollment(Path("/unused"), endpoint), (entry, device, "sensor.lab_state"))
            with self.assertRaises(ha_lab.AcceptanceError):
                ha_lab.enrollment(Path("/unused"), "https://192.168.0.2:18081")
            registries["core.device_registry"].append(registries["core.device_registry"][0])
            with self.assertRaises(ha_lab.AcceptanceError):
                ha_lab.enrollment(Path("/unused"), endpoint)

    def test_restart_once_then_clear_only_same_served_message(self):
        from contextlib import ExitStack
        config = Path("/tmp/daylight-ha-test/config")
        container = self.container(config)
        identity = container["Id"]
        new = {**container, "State": {**container["State"], "StartedAt": "new"}}
        target = ("entry", "device", "sensor.lab_state")
        idle = {"revision": 0, "remaining_seconds": 0}
        delivered = {"revision": 1, "last_served_revision": 1, "remaining_seconds": 165}
        for case in ("pass", "no_new_process", "replaced", "extended", "unserved", "denied"):
            with self.subTest(case=case), ExitStack() as stack:
                now = [0]
                restarted = [False]
                ha = unittest.mock.Mock()
                ha.state.return_value = ("idle", idle)
                def inspect(config, identity):
                    return new if restarted[0] and case != "no_new_process" else container
                def restart(*args, **kw):
                    self.assertEqual(args, ("restart", "--time", "10", identity))
                    self.assertEqual(kw, {"timeout": 30})
                    restarted[0] = True
                after = {**delivered, "remaining_seconds": 90}
                if case == "replaced":
                    after["revision"] = 2
                if case == "extended":
                    after["remaining_seconds"] = 180
                if case == "unserved":
                    after["last_served_revision"] = None
                checkpoints = iter((("idle", idle, 0), ("message", delivered, 15),
                                    ("message", after, 90), ("idle", {"revision": 2, "remaining_seconds": 0}, 91)))
                def await_mock(ha, entity, predicate, seconds, guard):
                    state, attributes, clock = next(checkpoints)
                    now[0] = clock
                    guard()
                    if not predicate(state, attributes):
                        raise ha_lab.AcceptanceError("state not observed")
                    return attributes
                command = stack.enter_context(patch.object(ha_lab, "docker", side_effect=restart))
                stack.enter_context(patch.object(ha_lab, "inspect_container", side_effect=inspect))
                stack.enter_context(patch.object(ha_lab, "verify_local_listener"))
                stack.enter_context(patch.object(ha_lab, "await_state", side_effect=await_mock))
                stack.enter_context(patch.object(ha_lab.time, "monotonic", side_effect=lambda: now[0]))
                stack.enter_context(patch.object(ha_lab, "say"))
                def ready():
                    if case == "denied":
                        raise ha_lab.AcceptanceError("not authorized")
                if case == "pass":
                    ha_lab.run_acceptance(config, container, ha, "2026.11.1", target, ready)
                    command.assert_called_once()
                    self.assertEqual(ha.request.call_count, 2)
                    self.assertEqual(ha.request.call_args.args, ("/api/services/flightwall_display/clear_message", {"device_id": "device"}))
                else:
                    with self.assertRaises(ha_lab.AcceptanceError):
                        ha_lab.run_acceptance(config, container, ha, "2026.11.1", target, ready)
                    self.assertEqual(command.call_count, 0 if case == "denied" else 1)
                    self.assertEqual(ha.request.call_count, 0 if case == "denied" else 1)


if __name__ == "__main__":
    unittest.main()

