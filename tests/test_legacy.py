# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Compatibility entry points use managed argv and mock-only tool invocations."""

from __future__ import annotations

import contextlib
import importlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

from InformationGathering import autosrc_msfvulns as msf
from WebHacking import sqlmap_auto as sqlmap
from WebHacking.web import WebHacking


class SQLMapCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.root_patch = patch.object(sqlmap.rt, "get_results_root", return_value=self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)
        self.runner = Mock(return_value=object())

    def test_url_and_quoted_database_are_single_argv_values(self):
        result = sqlmap.run_check("u", "http://web.htb/?id=1", "",
                                  '--dbs -D "lab database"', runner=self.runner)
        command, saved = self.runner.call_args.args
        self.assertIs(result, self.runner.return_value)
        self.assertEqual(command[:3], ["sqlmap", "-u", "http://web.htb/?id=1"])
        self.assertEqual(command[command.index("-D") + 1], "lab database")
        self.assertEqual(saved, str(self.root / "WebHacking" / "SQLMap-Auto"))
        self.assertEqual(command[-1], "--output-dir=" + saved)

    def test_proxy_log_and_raw_request_use_distinct_flags(self):
        source = self.root / "request file.txt"
        source.touch()
        for kind, flag in (("f", "-l"), ("r", "-r")):
            with self.subTest(kind=kind):
                sqlmap.run_check(kind, "", str(source), ["--dbs"], runner=self.runner)
                self.assertEqual(self.runner.call_args.args[0][:3], ["sqlmap", flag, str(source)])

    def test_rejects_missing_source_and_nested_argv_before_launch(self):
        for kind, url, file_path, options in (
            ("", "", "", []), ("u", "", "", []),
            ("f", "", "missing-file", []),
            ("u", "http://web.htb", "", [["--dbs"]]),
        ):
            with self.subTest(kind=kind, options=options), contextlib.redirect_stdout(io.StringIO()):
                self.assertIsNone(sqlmap.run_check(kind, url, file_path, options, runner=self.runner))
        self.runner.assert_not_called()

    def test_interactive_sql_shell_requires_terminal_mode(self):
        with patch.object(sqlmap.rt, "get_execution_mode", return_value="background"), \
             contextlib.redirect_stdout(io.StringIO()):
            sqlmap.run_check("u", "http://web.htb", "", ["--sql-shell"], runner=self.runner)
        self.runner.assert_not_called()
        with patch.object(sqlmap.rt, "get_execution_mode", return_value="terminal"):
            sqlmap.run_check("u", "http://web.htb", "", ["--sql-shell"], runner=self.runner)
        self.assertIn("--sql-shell", self.runner.call_args.args[0])
        self.assertNotIn("--batch", self.runner.call_args.args[0])

    def test_default_runner_is_managed_and_honours_global_mode(self):
        with patch.object(sqlmap.rt, "runBackground", self.runner):
            sqlmap.run_check("u", "http://web.htb", "", ["--current-user"])
        self.runner.assert_called_once()

    def test_custom_command_keeps_shell_syntax_literal(self):
        with patch.object(sqlmap.rt, "runBackground", self.runner):
            sqlmap.run_custom_command("python -c 'print(1)' ';' '$(fixture)' 'a b'")
        self.assertEqual(self.runner.call_args.args[0],
                         ["python", "-c", "print(1)", ";", "$(fixture)", "a b"])

    def test_custom_command_rejects_empty_and_bad_quotes(self):
        with patch.object(sqlmap.rt, "runBackground", self.runner), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertIsNone(sqlmap.run_custom_command(""))
            self.assertIsNone(sqlmap.run_custom_command("python 'unterminated"))
        self.runner.assert_not_called()

    def test_menu_dump_all_uses_flat_arguments(self):
        # Set URL, select dump, supply a database, then exit.
        inputs = ["1", "u", "http://web.htb", "", "7", "lab database", "", "0"]
        with patch("builtins.input", side_effect=inputs), \
             patch.object(sqlmap, "run_check") as run_check, \
             contextlib.redirect_stdout(io.StringIO()):
            sqlmap.interactive_sqlmap()
        run_check.assert_called_once_with("u", "http://web.htb", "", ["-D", "lab database", "--dump-all"])

    def test_standalone_menu_can_select_terminal_execution(self):
        with patch("builtins.input", side_effect=["10", "terminal", "", "0"]), \
             patch.object(sqlmap.rt, "set_execution_mode", return_value="terminal") as set_mode, \
             contextlib.redirect_stdout(io.StringIO()):
            sqlmap.interactive_sqlmap()
        set_mode.assert_called_once_with("terminal")

    def test_missing_binary_reports_actionable_failure_without_argv(self):
        self.runner.side_effect = FileNotFoundError("fixture secret in diagnostic argv")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertIsNone(sqlmap.run_check("u", "http://web.htb", "", [], runner=self.runner))
        self.assertIn("Could not start SQLMap", output.getvalue())
        self.assertNotIn("fixture secret", output.getvalue())

    def test_web_shell_sqlmap_uses_raw_request_and_category_runner(self):
        source = self.root / "request.txt"
        source.touch()
        shell = WebHacking.__new__(WebHacking)
        shell.url, shell.request_file = "", str(source)
        shell.resultsPath = str(self.root / "WebHacking")
        shell.run = self.runner
        shell.do_sqlmap('--dbs -D "lab database"')
        command, saved = self.runner.call_args.args
        self.assertEqual(command[:3], ["sqlmap", "-r", str(source)])
        self.assertEqual(saved, shell.resultsPath)
        self.assertEqual(command[command.index("-D") + 1], "lab database")


class MetasploitCompatibilityTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.conn = MagicMock()
        self.cursor = self.conn.cursor.return_value.__enter__.return_value
        self.cursor.fetchall.return_value = [("CVE-2025-1234",)]
        self.driver = SimpleNamespace(connect=Mock(return_value=self.conn))
        self.driver_patch = patch.dict(sys.modules, {"psycopg2": self.driver})
        self.driver_patch.start()
        self.addCleanup(self.driver_patch.stop)
        self.root_patch = patch.object(msf.rt, "get_results_root", return_value=self.root)
        self.root_patch.start()
        self.addCleanup(self.root_patch.stop)
        self.runner_patch = patch.object(msf.rt, "runBackground", return_value=object())
        self.runner = self.runner_patch.start()
        self.addCleanup(self.runner_patch.stop)

    def test_import_needs_no_postgres_driver(self):
        with patch.dict(sys.modules, {"psycopg2": None}):
            self.assertIs(importlib.reload(msf), msf)

    def test_hostile_references_never_become_msf_commands(self):
        self.cursor.fetchall.return_value = [
            ("CVE-2025-1234",), ("CVE-2025-1234",), ("CVE-2024-5678",),
            ("CVE-2025-1234;system fixture",), ("CVE-2025-1234\nexit",),
            (None,), ("CVE-2025-" + "1" * 100,), ("CVE-not-canonical",),
        ]
        with contextlib.redirect_stdout(io.StringIO()):
            tasks = msf.main()
        command, saved = self.runner.call_args.args
        self.assertEqual(len(tasks), 1)
        self.assertEqual(command[command.index("-x") + 1],
                         "search cve:2024-5678;search cve:2025-1234;exit")
        self.assertEqual(command[-1], str(Path(saved) / "searchVulns.txt"))
        self.conn.close.assert_called_once()

    def test_no_valid_cve_does_not_start_unfiltered_search(self):
        self.cursor.fetchall.return_value = [("not-a-CVE",)]
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(msf.main(), [])
        self.runner.assert_not_called()

    def test_search_batches_are_bounded_without_dropping_references(self):
        self.cursor.fetchall.return_value = [(f"CVE-2025-{1000 + number}",) for number in range(205)]
        with contextlib.redirect_stdout(io.StringIO()):
            tasks = msf.main()
        self.assertEqual(len(tasks), 3)
        programs = [call.args[0][3] for call in self.runner.call_args_list]
        self.assertEqual([program.count("search cve:") for program in programs], [100, 100, 5])
        self.assertEqual(len(set(call.args[0][-1] for call in self.runner.call_args_list)), 3)

    def test_connection_is_closed_when_query_fails(self):
        self.cursor.execute.side_effect = RuntimeError("fixture query failure")
        with self.assertRaises(RuntimeError):
            msf.main()
        self.conn.close.assert_called_once()
        self.runner.assert_not_called()

    def test_missing_driver_has_actionable_message(self):
        output = io.StringIO()
        with patch.dict(sys.modules, {"psycopg2": None}), contextlib.redirect_stdout(output):
            self.assertEqual(msf.main(), [])
        self.assertIn("psycopg2-binary", output.getvalue())
        self.runner.assert_not_called()

    def test_invalid_port_stops_before_connect(self):
        with patch.dict(os.environ, {"NETSPION_MSF_DB_PORT": "70000"}), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(msf.main(), [])
        self.driver.connect.assert_not_called()


if __name__ == "__main__":
    unittest.main()
