# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Installers: what they cover and what they write. Nothing is downloaded or installed."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dashboard import server as web
from services import REGISTRY
from utils import run_task as rt

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "install.sh").read_text(encoding="utf-8")
WINDOWS = (ROOT / "install.ps1").read_bytes()


def pairs(name: str) -> dict[str, str]:
    return dict(item.split(":") for item in re.search(rf'^{name}="([^"]+)"', SCRIPT, re.MULTILINE)[1].split())


class InstallerContentTests(unittest.TestCase):
    def test_the_default_profile_covers_every_tool_of_the_panel(self):
        used = {tool for module in REGISTRY.values() for action in module.actions.values() for tool in action.tools}
        self.assertEqual(used - set(pairs("PANEL_TOOLS")), {"waybackurls"})  # Kali does not package it

    def test_scripts_keep_the_format_their_shell_needs(self):
        self.assertNotIn(b"\r", (ROOT / "install.sh").read_bytes())
        self.assertTrue(WINDOWS.isascii())
        # Nothing may run before the whole file has arrived through a pipe.
        self.assertTrue(SCRIPT.endswith('\nmain "$@"\n'))

    def test_downloads_come_only_from_the_project_repository(self):
        urls = set(re.findall(r"https://[^\s'\"}]+", SCRIPT + WINDOWS.decode()))
        self.assertTrue(urls and all("/mateogal/netspion" in url for url in urls), urls)

    @unittest.skipUnless(shutil.which("powershell"), "needs Windows PowerShell")
    def test_windows_installer_is_valid_powershell(self):
        code = ("$errors = $null; [void][Management.Automation.Language.Parser]::ParseFile("
                f"'{ROOT / 'install.ps1'}', [ref]$null, [ref]$errors); $errors | ForEach-Object {{ $_.Message }}")
        result = subprocess.run(["powershell", "-NoProfile", "-Command", code], capture_output=True, text=True, timeout=60)
        self.assertEqual((result.stdout.strip(), result.returncode), ("", 0))


@unittest.skipUnless(sys.platform == "linux" and shutil.which("bash"), "needs Bash on Linux")
class InstallerFilesTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="net spion ")  # with a space on purpose
        self.addCleanup(temporary.cleanup)
        self.home = Path(temporary.name)

    def bash(self, code, *arguments, **environment):
        clean = {k: v for k, v in os.environ.items() if not k.startswith(("NETSPION", "XDG_", "SUDO_"))}
        return subprocess.run(["bash", "-c", code, "bash", *arguments], capture_output=True, text=True, timeout=60,
                              stdin=subprocess.DEVNULL, cwd=self.home, env=clean | {"HOME": str(self.home), **environment})

    def configured(self):
        """The files written by the installer, with a stand-in for the Python environment."""
        python = self.home / ".local/share/netspion/venv/bin/python"
        python.parent.mkdir(parents=True)
        python.write_text('#!/bin/sh\necho "$PWD|$NETSPION_RESULTS_DIR|$*"\n', encoding="utf-8")
        python.chmod(0o755)
        functions = SCRIPT.removesuffix('main "$@"\n')
        result = self.bash(functions + '\nAPP=$1; PROFILE=panel; configure', str(ROOT))
        self.assertEqual(result.returncode, 0, result.stderr)
        return str(self.home / ".local/bin/netspion")

    def test_the_command_starts_the_panel_with_the_permanent_results_folder(self):
        command = self.configured()
        results = self.home / "netspion"
        self.assertEqual(results.stat().st_mode & 0o777, 0o700)
        for arguments, expected in (([], "-m dashboard --open"), (["--port", "9"], "-m dashboard --open --port 9"), (["cli"], "main.py")):
            with self.subTest(arguments=arguments):
                self.assertEqual(self.bash('"$@"', command, *arguments).stdout.strip(), f"{ROOT}|{results}|{expected}")
        self.assertIn("|/elsewhere|", self.bash('"$@"', command, NETSPION_RESULTS_DIR="/elsewhere").stdout)
        self.assertEqual(self.bash('"$@"', command, "help").returncode, 0)

    def test_repeating_keeps_the_configuration_and_uninstalling_keeps_the_results(self):
        self.configured()
        settings = self.home / ".config/netspion/env"
        settings.write_text(f"NETSPION_RESULTS_DIR='{self.home}/clientes'\n", encoding="utf-8")
        functions = SCRIPT.removesuffix('main "$@"\n')
        self.bash(functions + '\nAPP=$1; PROFILE=panel; configure; configure', str(ROOT))
        self.assertEqual((self.home / ".bashrc").read_text().count("# netspion"), 1)
        kept = self.home / "clientes/informe.txt"
        kept.write_text("x", encoding="utf-8")
        self.assertEqual(self.bash(SCRIPT, "--uninstall", "--yes").returncode, 0)
        self.assertTrue(kept.exists() and settings.exists())
        self.assertFalse((self.home / ".local/bin/netspion").exists() or (self.home / ".local/share/netspion").exists())

    def test_checking_changes_nothing(self):
        self.assertNotEqual(self.bash(SCRIPT, "--check").returncode, 0)
        self.assertEqual(list(self.home.iterdir()), [])


class OpenBrowserTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "posix", "needs POSIX permissions")
    def test_the_token_is_not_passed_as_an_argument_on_linux(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(rt, "DEFAULT_RESULTS_ROOT", Path(folder)), \
             patch.object(web.threading, "Thread") as thread, patch.dict(os.environ, {"DISPLAY": ":0"}):
            os.environ.pop("WSL_DISTRO_NAME", None)
            server = web.Dashboard(0)
            self.addCleanup(server.server_close)
            page = web.open_browser(server)
            address = thread.call_args.kwargs["args"][0]
            self.assertTrue(address.startswith("file://"))
            self.assertNotIn(server.token, address)
            self.assertIn(server.token, page.read_text(encoding="utf-8"))
            self.assertEqual(page.stat().st_mode & 0o077, 0)

    def test_without_a_desktop_nothing_is_opened(self):
        with patch.dict(os.environ, clear=True), patch.object(web.os, "name", "posix"), \
             patch.object(web.threading, "Thread") as thread:
            self.assertIsNone(web.open_browser(None))
        thread.assert_not_called()


if __name__ == "__main__":
    unittest.main()
