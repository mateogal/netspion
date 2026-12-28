# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
import contextlib
import importlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from utils import logger, run_task as rt


class ShellTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.patch = patch.object(rt, "DEFAULT_RESULTS_ROOT", self.root)
        self.patch.start()
        self.saved_log = logger._LOG
        logger._LOG = None

    def tearDown(self):
        if logger._LOG is not None:
            for handler in list(logger._LOG.handlers):
                handler.close()
                logger._LOG.removeHandler(handler)
        logger._LOG = self.saved_log
        self.patch.stop()
        self.temp.cleanup()

    def construct(self, module, name):
        with contextlib.redirect_stdout(io.StringIO()):
            return getattr(importlib.import_module(module), name)()

    def test_every_shell_constructs_with_tools_absent_and_utils_registered(self):
        shells = [("main", "NetspionShell"), ("ActiveDirectory.ad", "ADHacking"),
                  ("InformationGathering.active_info", "ActiveIGShell"),
                  ("InformationGathering.passive_info", "PassiveIGShell"),
                  ("WebHacking.web", "WebHacking"), ("Wifi.wifi", "WifiShell"),
                  ("Passwords.password_crack", "PasswordCrackingShell"),
                  ("Exploitation.exploitation", "ExploitationShell"),
                  ("PostExploitation.postexploitation", "PostExploitationShell"),
                  ("Osint.osint", "OsintShell"), ("Reporting.reporting", "ReportingShell"),
                  ("Evasion.evasion", "EvasionShell")]
        for module, name in shells:
            with self.subTest(module=module):
                shell = self.construct(module, name)
                self.assertTrue(hasattr(shell, "do_check_processes"))
                self.assertTrue(hasattr(shell, "do_end_process"))
                self.assertEqual(Path(shell.resultsPath).parent, self.root)
                self.assertEqual(Path(shell.resultsPath + "file.txt").parent, shell.results_dir)

    def test_http_server_is_python3_scoped_and_bound(self):
        shell = self.construct("main", "NetspionShell")
        shell.run = Mock()
        with contextlib.redirect_stdout(io.StringIO()):
            shell.do_httpsrv("")
        argv = shell.run.call_args.args[0]
        self.assertEqual(argv[1:4], ["-m", "http.server", "4444"])
        self.assertEqual(argv[argv.index("--bind") + 1], "127.0.0.1")
        self.assertEqual(Path(argv[-1]), self.root / "HTTPServer")
        self.assertTrue((self.root / "HTTPServer").is_dir())

    def test_invalid_port_never_starts_listener(self):
        shell = self.construct("main", "NetspionShell")
        shell.run = Mock()
        shell.perror = Mock()
        shell.port = "70000"
        shell.do_httpsrv("")
        shell.do_netcat("")
        shell.run.assert_not_called()

    def test_base_run_does_not_log_password(self):
        shell = self.construct("main", "NetspionShell")
        with patch.object(rt, "runBackground"):
            shell.run(["tool", "-p", "fixture-secret", "domain/user:fixture-secret@host"])
        for handler in logger._LOG.handlers:
            handler.flush()
        self.assertNotIn("fixture-secret", (self.root / "netspion.log").read_text())

    def test_base_run_invalid_argv_is_actionable(self):
        shell = self.construct("main", "NetspionShell")
        shell.perror = Mock()
        with patch.object(rt, "runBackground") as runner:
            self.assertIsNone(shell.run([]))
            self.assertIsNone(shell.run(["tool", ["bad"]]))
            runner.assert_not_called()
        self.assertEqual(shell.perror.call_count, 2)

    def test_crowbar_targets_one_host_and_the_port_goes_apart(self):
        shell = self.construct("Passwords.password_crack", "PasswordCrackingShell")
        shell.run, shell.perror = Mock(), Mock()
        shell.target, shell.user, shell.wordlist = "192.0.2.1", "user", "words.txt"
        for command, port, expected in ((shell.do_crowbar_rdp, "22", "3389"), (shell.do_crowbar_rdp, "3390", "3390"),
                                        (shell.do_crowbar_ssh, "22", "22"), (shell.do_crowbar_ssh, "2222", "2222")):
            with self.subTest(command=command.__name__, port=port), patch("builtins.input", return_value="id_key"):
                shell.port = port
                command("")
                argv = shell.run.call_args.args[0]
                self.assertEqual(argv[argv.index("-s") + 1], "192.0.2.1/32")
                self.assertEqual(argv[argv.index("-p") + 1], expected)
                self.assertEqual(argv[2], "rdp" if "rdp" in command.__name__ else "sshkey")
        shell.run.reset_mock()
        for target, port in (("192.0.2.0/24", "22"), ("192.0.2.1-192.0.2.9", "22"), ("lab.htb", "22"), ("192.0.2.1", "0")):
            shell.target, shell.port = target, port
            shell.do_crowbar_rdp("")
        shell.run.assert_not_called()
        self.assertEqual(shell.perror.call_count, 4)

    def test_hydra_respects_the_port(self):
        shell = self.construct("Passwords.password_crack", "PasswordCrackingShell")
        shell.run, shell.perror = Mock(), Mock()
        shell.target, shell.user, shell.wordlist = "192.0.2.1", "user", "words.txt"
        for command in (shell.do_hydra_bf, shell.do_hydra_userlist):
            for service, port, expected in (("ssh", "22", []), ("ftp", "22", []), ("ssh", "2222", ["-s", "2222"])):
                with self.subTest(command=command.__name__, port=port), patch("builtins.input", return_value="users.txt"):
                    shell.service, shell.port = service, port
                    command("")
                    argv = shell.run.call_args.args[0]
                    self.assertEqual(argv[5:argv.index("-o")], expected)
                    self.assertEqual(argv[-2:], ["192.0.2.1", service])
        shell.run.reset_mock()
        shell.port = "70000"
        shell.do_hydra_bf("")
        shell.run.assert_not_called()
        shell.perror.assert_called_once()

    def test_hashcat_uses_the_rules_that_exist(self):
        module = importlib.import_module("Passwords.password_crack")
        shell = self.construct("Passwords.password_crack", "PasswordCrackingShell")
        shell.run, shell.perror = Mock(), Mock()
        shell.hash_file, shell.wordlist = "hashes.txt", "words.txt"
        new, old = self.root / "best66.rule", self.root / "best64.rule"
        with patch.object(module, "BEST_RULES", (str(new), str(old))):
            shell.do_hashcat_rules("")
            shell.run.assert_not_called()
            self.assertIn("not found", shell.perror.call_args.args[0])
            for path in (old, new):
                path.touch()
                shell.do_hashcat_rules("")
                self.assertEqual(shell.run.call_args.args[0][-2:], ["-r", str(path)])


if __name__ == "__main__":
    unittest.main()
