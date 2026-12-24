# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Installers: what they cover and what they write. Nothing is downloaded or installed."""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import install_tools
from dashboard import server as web
from services import REGISTRY
from utils import run_task as rt

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "install.sh").read_text(encoding="utf-8")
WINDOWS = (ROOT / "install.ps1").read_bytes()


def pairs(name: str) -> dict[str, str]:
    return dict(item.split(":") for item in words(name) if not item.startswith("="))


def words(name: str) -> list[str]:
    return re.search(rf'^{name}="([^"]+)"', SCRIPT, re.MULTILINE)[1].split()


class InstallerContentTests(unittest.TestCase):
    def test_the_default_profile_covers_every_tool_of_the_panel(self):
        used = {tool for module in REGISTRY.values() for action in module.actions.values() for tool in action.tools}
        self.assertEqual(used - set(pairs("PANEL_TOOLS")), {"waybackurls"})  # Kali does not package it

    def test_other_distributions_get_the_same_tools(self):
        kali = set(pairs("PANEL_TOOLS"))
        for family in ("APT", "DNF", "PACMAN"):
            with self.subTest(family=family):
                self.assertEqual(kali - set(pairs(f"{family}_PANEL")) - set(words("NATIVE_PANEL")), set())
                cli = set(pairs("CLI_TOOLS")) - set(pairs(f"{family}_PANEL")) - set(pairs(f"{family}_CLI")) - set(words("NATIVE_CLI"))
                # netexec replaces crackmapexec; Metasploit has its own repository for apt and dnf.
                self.assertLessEqual(cli, {"crackmapexec", "msfconsole"})
        self.assertLessEqual({*words("NATIVE_PANEL"), *words("NATIVE_CLI"), "seclists"}, set(install_tools.NAMES))
        self.assertIn("crackmapexec", install_tools.PYTHON["netexec"][2])

    def test_scripts_keep_the_format_their_shell_needs(self):
        self.assertNotIn(b"\r", (ROOT / "install.sh").read_bytes())
        self.assertTrue(WINDOWS.isascii())
        # Nothing may run before the whole file has arrived through a pipe.
        self.assertTrue(SCRIPT.endswith('\nmain "$@"\n'))

    def test_downloads_come_only_from_official_sources(self):
        urls = set(re.findall(r"https://[^\s'\"}]+", SCRIPT + WINDOWS.decode()))
        self.assertTrue(urls and all("/mateogal/netspion" in url or ".metasploit.com/" in url for url in urls), urls)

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

    @unittest.skipIf(shutil.which("bloodhound-setup"), "BloodHound is installed here")
    def test_bloodhound_uses_containers_only_outside_kali(self):
        command, release, log = self.configured(), self.home / "os-release", self.home / "calls"
        engine = self.home / "engine"  # a stand-in: no real container is ever started or removed
        engine.write_text(f'#!/bin/sh\necho "$*" >>"{log}"\n[ "$1" != run ]\n', encoding="utf-8")
        engine.chmod(0o755)
        environment = {"NETSPION_OS_RELEASE": str(release), "NETSPION_CONTAINERS": str(engine)}

        release.write_text("ID=kali\n", encoding="utf-8")
        missing = self.bash('"$@"', command, "bloodhound", **environment)
        self.assertEqual(missing.returncode, 1)
        self.assertIn("no está instalado", missing.stderr)
        self.assertFalse(log.exists())

        release.write_text("ID=debian\n", encoding="utf-8")
        with socket.socket() as probe:
            if probe.connect_ex(("127.0.0.1", 8080)) == 0:
                self.skipTest("port 8080 is in use")
        failed = self.bash('"$@"', command, "bloodhound", **environment)
        self.assertEqual(failed.returncode, 1)
        self.assertIn("No arrancó", failed.stderr)
        calls, settings = log.read_text(), self.home / ".local/share/netspion/bloodhound.env"
        self.assertEqual(re.findall(r" -p (\S+)", calls), ["127.0.0.1:8080:8080"])
        self.assertEqual(settings.stat().st_mode & 0o777, 0o600)
        secrets = re.findall(r"^(?:POSTGRES_PASSWORD|bhe_default_admin_password)=(.+)$", settings.read_text(), re.MULTILINE)
        self.assertEqual(len(secrets), 2)
        self.assertFalse(any(secret in calls + failed.stdout + failed.stderr for secret in secrets))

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

    def test_the_choices_of_the_last_time_are_kept(self):
        functions = SCRIPT.removesuffix('main "$@"\n')
        show = functions + '\ncheck_only() { echo "$PROFILE $BLOODHOUND $AMASS"; }\nmain --check "$@"'
        chosen = self.home / ".local/share/netspion/profile"
        chosen.parent.mkdir(parents=True)
        for saved, options, expected in (
                (None, [], "full 1 1"), ("panel", [], "panel 1 1"), ("full bloodhound=0 amass=0", [], "full 0 0"),
                ("full bloodhound=0 amass=0", ["--full"], "full 1 1"), (None, ["--no-bloodhound", "--full"], "full 0 1"),
                ("minimal bloodhound=1 amass=1", ["--panel"], "panel 1 1")):
            with self.subTest(saved=saved, options=options):
                chosen.unlink(missing_ok=True)
                if saved:
                    chosen.write_text(saved + "\n", encoding="utf-8")
                self.assertEqual(self.bash(show, *options).stdout.strip(), expected)

    def test_the_system_decides_where_the_tools_come_from(self):
        functions = SCRIPT.removesuffix('main "$@"\n')
        release = self.home / "os-release"
        for content, family in (("ID=kali\nID_LIKE=debian", "kali"), ("ID=debian", "apt"), ('ID=linuxmint\nID_LIKE="ubuntu debian"', "apt"),
                                ("ID=fedora", "dnf"), ("ID=arch", "pacman"), ("ID=manjaro\nID_LIKE=arch", "pacman"),
                                ('ID=rocky\nID_LIKE="rhel centos fedora"', ""), ("ID=alpine", "")):
            with self.subTest(content=content):
                release.write_text(content + "\n", encoding="utf-8")
                show = functions + '\nhave() { return 1; }; package_installed() { return 1; }\nPROFILE=full BLOODHOUND=1; find_missing; ' \
                                   'echo "$FAMILY|${MISSING[*]}|${NATIVE[*]}"'
                found, packages, native = self.bash(show, NETSPION_OS_RELEASE=str(release)).stdout.strip("\n").split("|")
                self.assertEqual(found, family)
                if family == "kali":
                    self.assertIn("bloodhound", packages.split())
                    self.assertEqual(native, "")
                elif family:
                    self.assertIn("podman", packages.split())
                    self.assertTrue({"nuclei", "netexec"} <= set(native.split()))
                    self.assertEqual("wpscan" in native.split(), family != "pacman")
                    self.assertEqual("metasploit" in native.split(), family != "pacman")
        release.write_text("ID=alpine\n", encoding="utf-8")
        refused = self.bash(SCRIPT, "--yes", NETSPION_OS_RELEASE=str(release))
        self.assertEqual(refused.returncode, 1)
        self.assertIn("no está entre los sistemas compatibles", refused.stderr)

    def test_checking_changes_nothing(self):
        self.assertNotEqual(self.bash(SCRIPT, "--check").returncode, 0)
        self.assertEqual(list(self.home.iterdir()), [])


class WslSettingsTests(unittest.TestCase):
    def test_systemd_is_enabled_without_losing_other_settings(self):
        code = re.search(r"<<'WSLCONF'[^\n]*\n(.*?)\nWSLCONF\n", SCRIPT, re.DOTALL)[1]
        with tempfile.TemporaryDirectory() as folder:
            settings = Path(folder) / "wsl.conf"
            for before, expected in (
                    (None, "[boot]\nsystemd=true"),
                    ("[user]\ndefault=ana\n", "[user]\ndefault=ana\n\n[boot]\nsystemd=true"),
                    ("[boot]\nsystemd = false\ncommand=x\n[user]\ndefault=ana\n",
                     "[boot]\nsystemd=true\ncommand=x\n[user]\ndefault=ana")):
                with self.subTest(before=before):
                    settings.unlink(missing_ok=True)
                    if before:
                        settings.write_text(before, encoding="utf-8")
                    result = subprocess.run([sys.executable, "-c", code.replace('"/etc/wsl.conf"', repr(str(settings)))],
                                            capture_output=True, text=True, timeout=30, check=True)
                    self.assertEqual(result.stdout.strip(), expected)


@unittest.skipUnless(shutil.which("powershell") and os.name == "nt", "needs Windows PowerShell")
class ContinuationTests(unittest.TestCase):
    def test_the_installer_continues_once_after_a_restart_with_the_same_options(self):
        key = f"HKCU:\\Software\\NetspionTest{os.getpid()}"
        with tempfile.TemporaryDirectory(prefix="net spion ") as folder:
            code = (f"$ErrorActionPreference = 'Stop'; $tree = [Management.Automation.Language.Parser]::ParseFile('{ROOT / 'install.ps1'}', [ref]$null, [ref]$null);"
                    "$found = $tree.Find({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Register-Continuation' }, $true);"
                    # The copies come from this checkout instead of the network.
                    f"function Invoke-WebRequest {{ param([switch]$UseBasicParsing, $Uri, $OutFile) Copy-Item (Join-Path '{ROOT}' (Split-Path $Uri -Leaf)) $OutFile }};"
                    ". ([scriptblock]::Create($found.Extent.Text));"
                    f"try {{ Register-Continuation -Folder '{folder}' -Key '{key}' -Source 'https://example.invalid' -Options @{{ Panel = [switch]$true; Yes = [switch]$false; Distro = 'kali-linux' }};"
                    f"(Get-ItemProperty '{key}').Netspion }} finally {{ Remove-Item '{key}' -ErrorAction SilentlyContinue }}")
            result = subprocess.run(["powershell", "-NoProfile", "-Command", code], capture_output=True, text=True, timeout=60)
            line = result.stdout.replace("\r", "").replace("\n", "")
            self.assertIn(f'-File "{Path(folder) / "install.ps1"}"', line, result.stderr)
            self.assertIn(" -Panel", line)
            self.assertIn(" -Distro kali-linux", line)
            self.assertNotIn("-Yes", line)
            self.assertLess(len(line), 260)  # the longest value RunOnce accepts
            self.assertEqual({path.name for path in Path(folder).iterdir()}, {"install.ps1", "install.sh"})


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
