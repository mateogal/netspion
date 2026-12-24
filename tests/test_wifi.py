# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""AP tests use an in-memory network model; never touch interfaces/firewall."""

import contextlib
import io
import json
from pathlib import Path
import subprocess
import tempfile
import types
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import Mock, patch

from utils.network_session import NetworkSession, _journal_lock
from Wifi.wifi import WifiShell


class FakeNetwork:
    def __init__(self, *, up=False, addresses=None, fail_at=None):
        self.up = up
        self.addresses = list(addresses or ["198.51.100.2/24"])
        self.rules = set()
        self.calls = []
        self.mutations = 0
        self.fail_at = fail_at
        self.fail_delete = False

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        mutate = argv[:2] in (["ip", "link"], ["ip", "address"]) or (argv[0] == "iptables" and "-A" in argv)
        if mutate:
            self.mutations += 1
            if self.mutations == self.fail_at:
                return subprocess.CompletedProcess(argv, 2, "", "simulated failure")
        if argv[:3] == ["ip", "-j", "address"]:
            addresses = [{"family": "inet", "local": value.split("/")[0], "prefixlen": int(value.split("/")[1])} for value in self.addresses]
            return subprocess.CompletedProcess(argv, 0, json.dumps([{"flags": ["UP"] if self.up else [], "addr_info": addresses}]), "")
        if argv[:3] == ["ip", "-j", "link"]:
            return subprocess.CompletedProcess(argv, 0, "[{\"flags\":[\"UP\"]}]", "")
        if argv[:2] == ["ip", "link"]:
            self.up = argv[-1] == "up"
        elif argv[:3] == ["ip", "address", "add"]:
            self.addresses.append(argv[3])
        elif argv[:3] == ["ip", "address", "del"]:
            self.addresses.remove(argv[3])
        elif argv[0] == "iptables":
            op = next(value for value in ("-A", "-C", "-D") if value in argv)
            rule = tuple(value for value in argv if value != op)
            if op == "-A":
                self.rules.add(rule)
            elif op == "-C":
                return subprocess.CompletedProcess(argv, 0 if rule in self.rules else 1, "", "")
            elif self.fail_delete:
                return subprocess.CompletedProcess(argv, 2, "", "simulated permission failure")
            else:
                self.rules.discard(rule)
        return subprocess.CompletedProcess(argv, 0, "", "")


class NetworkSessionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name) / "Wifi"
        self.forwarding = Path(self.temporary.name) / "ip_forward"
        self.forwarding.write_text("0\n")
        self.forward_patch = patch.object(NetworkSession, "FORWARDING_PATH", self.forwarding)
        self.forward_patch.start()

    def tearDown(self):
        self.forward_patch.stop()
        self.temporary.cleanup()

    def create(self):
        return NetworkSession(self.directory, "wlan0", "eth0")

    def test_apply_and_rollback_preserves_existing_state_and_unrelated_rule(self):
        model = FakeNetwork()
        unrelated = ("iptables", "-w", "5", "INPUT", "-j", "ACCEPT")
        model.rules.add(unrelated)
        with patch("utils.network_session.rt.normalCapture", side_effect=model):
            session = self.create()
            session.apply()
            self.assertTrue(model.up)
            self.assertIn(session.AP_ADDRESS, model.addresses)
            self.assertEqual(self.forwarding.read_text().strip(), "1")
            self.assertEqual(session.rollback(), [])
            self.assertFalse(model.up)
            self.assertEqual(model.addresses, ["198.51.100.2/24"])
            self.assertEqual(model.rules, {unrelated})
            self.assertEqual(self.forwarding.read_text().strip(), "0")
            self.assertEqual(session.rollback(), [])

    def test_every_partial_mutation_failure_rolls_back(self):
        # link, address, then seven firewall mutations
        for fail_at in range(1, 10):
            with self.subTest(fail_at=fail_at):
                model = FakeNetwork(fail_at=fail_at)
                with patch("utils.network_session.rt.normalCapture", side_effect=model):
                    session = self.create()
                    with self.assertRaises(RuntimeError):
                        session.apply()
                    self.assertEqual(session.data["status"], "restored")
                    self.assertFalse(model.up)
                    self.assertEqual(model.addresses, ["198.51.100.2/24"])
                    self.assertEqual(model.rules, set())
                    self.assertEqual(self.forwarding.read_text().strip(), "0")

    def test_existing_ap_address_link_and_forwarding_not_removed(self):
        self.forwarding.write_text("1\n")
        model = FakeNetwork(up=True, addresses=[NetworkSession.AP_ADDRESS])
        with patch("utils.network_session.rt.normalCapture", side_effect=model):
            session = self.create()
            session.apply()
            session.rollback()
        self.assertTrue(model.up)
        self.assertEqual(model.addresses, [NetworkSession.AP_ADDRESS])
        self.assertEqual(self.forwarding.read_text().strip(), "1")

    def test_restore_after_restart_and_retry_failed_cleanup(self):
        model = FakeNetwork()
        with patch("utils.network_session.rt.normalCapture", side_effect=model):
            session = self.create()
            session.apply()
            journal = session.path
            restored = NetworkSession.load(journal, self.directory)
            model.fail_delete = True
            self.assertTrue(restored.rollback())
            self.assertEqual(restored.data["status"], "restore_failed")
            self.assertEqual(len(restored.data["pending_rules"]), 7)
            model.fail_delete = False
            retry = NetworkSession.load(journal, self.directory)
            self.assertEqual(retry.rollback(), [])
            self.assertEqual(retry.data["status"], "restored")
            self.assertEqual(model.rules, set())

    def test_cleanup_continues_even_when_journal_disk_is_unwritable(self):
        model = FakeNetwork()
        with patch("utils.network_session.rt.normalCapture", side_effect=model):
            session = self.create()
            session.apply()
            with patch.object(session, "_save", side_effect=OSError("simulated full disk")):
                self.assertTrue(session.rollback())
            self.assertEqual(model.rules, set())
            self.assertFalse(model.up)
            self.assertEqual(model.addresses, ["198.51.100.2/24"])
            self.assertEqual(self.forwarding.read_text().strip(), "0")

    def test_unknown_task_identity_stays_pending(self):
        model = FakeNetwork()
        task = types.SimpleNamespace(task_id="unobservable-task", status="unknown")
        with patch("utils.network_session.rt.normalCapture", side_effect=model):
            session = self.create()
            session.apply()
            session.add_task(task)
            with patch("utils.network_session.rt.list_processes", return_value=[task]), patch("utils.network_session.rt.endProcess") as end:
                self.assertTrue(session.rollback())
                end.assert_not_called()
            self.assertEqual(session.data["task_ids"], [task.task_id])
            self.assertEqual(session.data["status"], "restore_failed")

    def test_service_started_after_network_stopped_is_terminated(self):
        session = self.create()
        session.data["status"] = "restored"
        task = types.SimpleNamespace(task_id="late-started-task")
        with patch("utils.network_session.rt.endProcess", return_value=True) as end:
            with self.assertRaises(RuntimeError):
                session.add_task(task)
            end.assert_called_once_with(task.task_id)

    def test_stop_only_registered_tasks_and_reentrant_callback(self):
        model = FakeNetwork()
        own = types.SimpleNamespace(task_id="session-tool", status="running")
        unrelated = types.SimpleNamespace(task_id="unrelated-tool", status="running")
        with patch("utils.network_session.rt.normalCapture", side_effect=model):
            session = self.create()
            session.apply()
            session.add_task(own)
            def stop(identifier):
                self.assertEqual(identifier, own.task_id)
                own.status = "terminated"
                session.rollback()  # core callback while stopping task
                return True
            with patch("utils.network_session.rt.list_processes", return_value=[own, unrelated]), patch("utils.network_session.rt.endProcess", side_effect=stop) as end:
                self.assertEqual(session.rollback(), [])
                end.assert_called_once_with("session-tool")
        self.assertEqual(unrelated.status, "running")

    def test_no_second_session_until_recovery_complete(self):
        with patch("utils.network_session.rt.normalCapture", side_effect=FakeNetwork()):
            session = self.create()
            session.apply()
            second = self.create()
            with self.assertRaises(RuntimeError):
                second.apply()
            session.rollback()

    def test_stale_cleanup_cannot_modify_a_new_active_session(self):
        model = FakeNetwork()
        with patch("utils.network_session.rt.normalCapture", side_effect=model):
            original = self.create()
            original.apply()
            stale = NetworkSession.load(original.path, self.directory)
            self.assertEqual(original.rollback(), [])
            current = self.create()
            current.apply()
            calls_before = list(model.calls)
            rules_before = set(model.rules)
            original_journal = original.path.read_bytes()
            current_journal = current.path.read_bytes()
            self.assertEqual(stale.rollback(), [])
            self.assertEqual(model.calls, calls_before)
            self.assertEqual(model.rules, rules_before)
            self.assertTrue(model.up)
            self.assertIn(NetworkSession.AP_ADDRESS, model.addresses)
            self.assertEqual(self.forwarding.read_text().strip(), "1")
            self.assertEqual(original.path.read_bytes(), original_journal)
            self.assertEqual(current.path.read_bytes(), current_journal)
            self.assertEqual(stale.data["status"], "restored")
            current.rollback()

    def test_concurrent_stale_cleanup_objects_use_latest_journal(self):
        model = FakeNetwork()
        with patch("utils.network_session.rt.normalCapture", side_effect=model):
            original = self.create()
            original.apply()
            first = NetworkSession.load(original.path, self.directory)
            second = NetworkSession.load(original.path, self.directory)
            model.calls.clear()
            with ThreadPoolExecutor(max_workers=2) as workers:
                pending = [workers.submit(session.rollback) for session in (first, second)]
                self.assertEqual([future.result(timeout=5) for future in pending], [[], []])
            self.assertEqual(sum("-D" in command for command in model.calls), 7)
            self.assertEqual(sum(command == ["ip", "link", "set", "dev", "wlan0", "down"] for command in model.calls), 1)
            self.assertEqual(sum(command[:3] == ["ip", "address", "del"] for command in model.calls), 1)
            persisted = NetworkSession.load(original.path, self.directory)
            self.assertEqual(persisted.data["status"], "restored")
            self.assertEqual(persisted.data["pending_rules"], [])

    def test_reentrant_directory_lock_reuses_the_outer_flock(self):
        self.create()
        fcntl = types.SimpleNamespace(LOCK_EX=2, LOCK_UN=8, flock=Mock())
        with patch("utils.network_session.os", types.SimpleNamespace(name="posix")), patch.dict("sys.modules", {"fcntl": fcntl}):
            with _journal_lock(self.directory):
                with _journal_lock(self.directory):
                    pass
        self.assertEqual([call.args[1] for call in fcntl.flock.call_args_list], [2, 8])

    def test_stale_add_task_cannot_overwrite_restored_journal(self):
        model = FakeNetwork()
        with patch("utils.network_session.rt.normalCapture", side_effect=model):
            original = self.create()
            original.apply()
            stale = NetworkSession.load(original.path, self.directory)
            original.rollback()
            saved = original.path.read_bytes()
            task = types.SimpleNamespace(task_id="late-service")
            with patch("utils.network_session.rt.endProcess", return_value=True) as end:
                with self.assertRaises(RuntimeError):
                    stale.add_task(task)
                end.assert_called_once_with(task.task_id)
            self.assertEqual(original.path.read_bytes(), saved)

    def test_new_service_is_stopped_if_its_journal_disappeared(self):
        model = FakeNetwork()
        with patch("utils.network_session.rt.normalCapture", side_effect=model):
            session = self.create()
            session.apply()
            session.path.unlink()
            task = types.SimpleNamespace(task_id="unpersistable-service")
            with patch("utils.network_session.rt.endProcess", return_value=True) as end:
                with self.assertRaises(ValueError):
                    session.add_task(task)
                end.assert_called_once_with(task.task_id)

    def test_journal_rejects_arbitrary_firewall_commands(self):
        with patch("utils.network_session.rt.normalCapture", side_effect=FakeNetwork()):
            session = self.create()
            session.apply()
            data = json.loads(session.path.read_text())
            data["pending_rules"] = [["-F"]]
            session.path.write_text(json.dumps(data))
            with self.assertRaises(ValueError):
                NetworkSession.load(session.path, self.directory)

    def test_rules_are_scoped_and_identified(self):
        session = self.create()
        for rule in session.rules():
            self.assertIn("netspion:" + session.session_id, rule)
            self.assertTrue("-i" in rule or "-o" in rule)
            if "--dport" in rule and rule[rule.index("--dport") + 1] == "67":
                self.assertIn("--sport", rule)
                self.assertIn("wlan0", rule)
            else:
                self.assertTrue(session.AP_NETWORK in rule or "192.168.2.1" in rule)
        self.assertFalse(any("iptables-restore" in call for call in session.rules()))


class WifiAdapterTests(unittest.TestCase):
    def shell(self, directory):
        shell = object.__new__(WifiShell)
        shell.results_dir = Path(directory)
        shell.resultsPath = directory + "/"
        shell.ssid, shell.ap_channel = "HTB lab", "6"
        shell.ap_adapter, shell.masq_interface = "wlan0", "eth0"
        shell.adapter, shell.wifi_bssid, shell.channel = "wlan0mon", "02:00:00:00:00:01", "6"
        shell.device_bssid = ""
        shell._network_session = None
        shell.run = Mock()
        shell.perror = Mock()
        shell.poutput = Mock()
        return shell

    def test_invalid_config_does_not_prompt_or_mutate(self):
        with tempfile.TemporaryDirectory() as directory:
            shell = self.shell(directory)
            shell.ssid = "bad\nssid"
            with patch("builtins.input") as prompt, patch("Wifi.wifi.rt.normalCapture") as runner, contextlib.redirect_stdout(io.StringIO()):
                shell.do_rogueAPAttack("")
            prompt.assert_not_called()
            runner.assert_not_called()
            shell.run.assert_not_called()

    def test_declined_confirmation_does_not_change_network(self):
        with tempfile.TemporaryDirectory() as directory:
            shell = self.shell(directory)
            with patch("builtins.input", return_value="n"), patch("Wifi.wifi.rt.normalCapture") as runner:
                shell.do_rogueAPAttack("")
            runner.assert_not_called()
            shell.run.assert_not_called()

    def test_service_start_failure_restores_network(self):
        with tempfile.TemporaryDirectory() as directory:
            shell = self.shell(directory)
            shell.run.return_value = None
            model = FakeNetwork()
            forwarding = Path(directory) / "ip_forward"
            forwarding.write_text("0\n")
            with patch.object(NetworkSession, "FORWARDING_PATH", forwarding), patch("utils.network_session.rt.normalCapture", side_effect=model), patch("builtins.input", return_value="y"):
                shell.do_rogueAPAttack("")
            self.assertEqual(model.rules, set())
            self.assertFalse(model.up)
            self.assertEqual(forwarding.read_text().strip(), "0")

    def test_portal_uses_new_helper(self):
        # No import/execution of legacy PHP shell pipeline.
        with tempfile.TemporaryDirectory() as directory:
            shell = self.shell(directory)
            helper = types.ModuleType("Wifi.portal")
            helper.start_portal = Mock(return_value="portal-task")
            with patch.dict("sys.modules", {"Wifi.portal": helper}):
                self.assertEqual(shell.do_cpAttack(""), "portal-task")
            helper.start_portal.assert_called_once_with(shell)

    def test_invalid_radio_arguments_do_not_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            shell = self.shell(directory)
            shell.channel = "6\n7"
            shell.do_wifi_monitor("")
            shell.run.assert_not_called()
            shell.channel = "6"
            shell.adapter = "--invalid"
            # Interface grammar accepts '-' inside but not shell operators.
            shell.adapter = "wlan0;uname"
            shell.do_wps_crack("")
            shell.run.assert_not_called()

    def test_monitor_output_matches_airodump_capture_suffix(self):
        with tempfile.TemporaryDirectory() as directory:
            shell = self.shell(directory)
            shell.do_wifi_monitor("")
            argv = shell.run.call_args.args[0]
            prefix = argv[argv.index("-w") + 1]
            self.assertEqual(shell.capfile, prefix + "-01.cap")
            self.assertEqual(Path(prefix).parent, shell.results_dir)

    def test_managed_mode_is_explicit_restoration_command(self):
        with tempfile.TemporaryDirectory() as directory:
            shell = self.shell(directory)
            shell.do_managed_mode("")
            shell.run.assert_called_once_with(["airmon-ng", "stop", "wlan0mon"])


if __name__ == "__main__":
    unittest.main()
