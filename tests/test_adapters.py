# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Command-construction regressions: no external security tools are launched."""

from __future__ import annotations

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from ActiveDirectory.ad import ADHacking, _ntlm_pair, _relay_target, _publish_targets
from InformationGathering.passive_info import PassiveIGShell
from Osint.osint import OsintShell
from WebHacking.web import WebHacking
from utils.base_shell import BaseShell


def subject(shell_type, **settings):
    """Exercise the real command handler with only the process boundary replaced."""
    shell = shell_type.__new__(shell_type)
    shell.resultsPath = str(Path(tempfile.gettempdir()) / "netspion-test-output") + os.sep
    shell.results_dir = Path(shell.resultsPath)
    shell.run = Mock()
    shell.__dict__.update(settings)
    return shell


class WebAdapterTests(unittest.TestCase):
    def test_httpx_sends_configured_url(self):
        shell = subject(WebHacking, url="http://web.htb")
        shell.do_httpx("")
        command = shell.run.call_args.args[0]
        self.assertEqual(command[:3], ["httpx-toolkit", "-u", "http://web.htb"])
        self.assertNotIn("-l", command)

    def test_httpx_sends_file_path_with_spaces_as_one_argument(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "lab urls.txt"
            source.touch()
            shell = subject(WebHacking, url="http://unused.htb")
            shell.do_httpx(str(source))
            command = shell.run.call_args.args[0]
            self.assertEqual(command[:3], ["httpx-toolkit", "-l", str(source)])
            self.assertNotIn("http://unused.htb", command)

    def test_httpx_missing_file_does_not_start_tool(self):
        shell = subject(WebHacking, url="http://web.htb")
        with contextlib.redirect_stdout(io.StringIO()):
            shell.do_httpx("missing-lab-urls-file.txt")
        shell.run.assert_not_called()

    def test_gitleaks_valid_directory_launches(self):
        with tempfile.TemporaryDirectory() as directory:
            shell = subject(WebHacking, request_file=directory)
            shell.do_gitleaks("")
            command = shell.run.call_args.args[0]
            self.assertEqual(command[:6], ["gitleaks", "detect", "-v", "--redact", "-s", directory])
            self.assertEqual(Path(command[-1]).parent, Path(shell.resultsPath))

    def test_gitleaks_invalid_directory_does_not_launch(self):
        shell = subject(WebHacking, request_file="")
        with contextlib.redirect_stdout(io.StringIO()):
            shell.do_gitleaks("missing-lab-repository")
        shell.run.assert_not_called()

    def test_nuclei_expands_template_path_without_shell(self):
        with tempfile.TemporaryDirectory() as directory:
            templates = Path(directory) / "templates"
            templates.mkdir()
            shell = subject(WebHacking, url="http://web.htb")
            with patch("WebHacking.web.Path.expanduser", return_value=templates):
                shell.do_nuclei("")
            command = shell.run.call_args.args[0]
            self.assertEqual(command[-2:], ["-t", str(templates)])
            # Not "anywhere": Windows short paths such as RUNNER~1 contain one too.
            self.assertFalse(any(part.startswith("~") for part in command))


class OsintAdapterTests(unittest.TestCase):
    def test_httpx_sends_configured_domain(self):
        shell = subject(OsintShell, domain="lab.htb")
        shell.do_httpx("")
        self.assertEqual(shell.run.call_args.args[0][:3], ["httpx-toolkit", "-u", "lab.htb"])

    def test_httpx_file_source(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "subdomains.txt"
            source.touch()
            shell = subject(OsintShell, domain="lab.htb")
            shell.do_httpx(str(source))
            self.assertEqual(shell.run.call_args.args[0][:3], ["httpx-toolkit", "-l", str(source)])

    def test_httpx_missing_file_does_not_launch(self):
        shell = subject(OsintShell, domain="lab.htb")
        with contextlib.redirect_stdout(io.StringIO()):
            shell.do_httpx("missing-subdomains-file.txt")
        shell.run.assert_not_called()


class ActiveDirectoryAdapterTests(unittest.TestCase):
    def shell(self, **overrides):
        settings = dict(domain="lab.htb", user="student", hash="", target_name="",
                        addr="", dc_ip="", wordlist="", cert_file="")
        settings.update(overrides)
        return subject(ADHacking, **settings)

    def test_secretsdump_passes_hash_and_target(self):
        shell = self.shell(hash="a" * 32, target_name="dc.lab.htb")
        shell.do_secrets_dump_hashfile("")
        shell.run.assert_called_once_with([
            "impacket-secretsdump", "lab.htb/student@dc.lab.htb", "-hashes", _ntlm_pair("a" * 32),
        ])

    def test_secretsdump_preserves_lm_nt_pair(self):
        pair = "a" * 32 + ":" + "b" * 32
        shell = self.shell(hash=pair, dc_ip="192.0.2.10")
        shell.do_secrets_dump_hashfile("")
        self.assertEqual(shell.run.call_args.args[0][-1], pair)

    def test_secretsdump_requires_target_and_hash(self):
        for settings in ({"hash": "a" * 32}, {"target_name": "dc.lab.htb"}):
            with self.subTest(settings=settings):
                shell = self.shell(**settings)
                with contextlib.redirect_stdout(io.StringIO()):
                    shell.do_secrets_dump_hashfile("")
                shell.run.assert_not_called()

    def test_kerbrute_omits_unset_dc(self):
        shell = self.shell(wordlist="names.txt")
        shell.do_kerbrute_userenum("")
        self.assertEqual(shell.run.call_args.args[0],
                         ["kerbrute", "userenum", "-d", "lab.htb", "names.txt"])

    def test_kerbrute_uses_configured_dc(self):
        shell = self.shell(wordlist="names.txt", dc_ip="192.0.2.10")
        shell.do_kerbrute_userenum("")
        self.assertEqual(shell.run.call_args.args[0],
                         ["kerbrute", "userenum", "-d", "lab.htb", "--dc", "192.0.2.10", "names.txt"])

    def test_bloodhound_uses_hidden_password_prompt_and_no_empty_controller(self):
        shell = self.shell()
        with patch("ActiveDirectory.ad.getpass", return_value=" fixture-password ") as prompt:
            shell.do_bloodhound("")
        prompt.assert_called_once()
        command = shell.run.call_args.args[0]
        self.assertEqual(command[command.index("-p") + 1], " fixture-password ")
        self.assertNotIn("-ns", command)
        self.assertNotIn("-dc", command)
        self.assertNotIn("", command)

    def test_bloodhound_hash_avoids_password_prompt(self):
        shell = self.shell(hash="a" * 32, target_name="dc.lab.htb", dc_ip="192.0.2.10")
        with patch("ActiveDirectory.ad.getpass") as prompt:
            shell.do_bloodhound("")
        prompt.assert_not_called()
        command = shell.run.call_args.args[0]
        self.assertEqual(command[command.index("-dc") + 1], "dc.lab.htb")
        self.assertEqual(command[command.index("-ns") + 1], "192.0.2.10")

    def test_bloodhound_does_not_spawn_without_credentials(self):
        shell = self.shell()
        with patch("ActiveDirectory.ad.getpass", return_value=""), \
             contextlib.redirect_stdout(io.StringIO()):
            shell.do_bloodhound("")
        shell.run.assert_not_called()

    def test_certipy_find_hash_flag_and_optional_dc(self):
        shell = self.shell(hash="a" * 32)
        shell.do_certipy_find("")
        command = shell.run.call_args.args[0]
        self.assertIn("-hashes", command)
        self.assertNotIn("--hashes", command)
        self.assertNotIn("-dc-ip", command)
        self.assertNotIn("", command)
        self.assertEqual(command[command.index("-u") + 1], "student@lab.htb")

    def test_certipy_auth_uses_pfx_certificate(self):
        with tempfile.TemporaryDirectory() as directory:
            certificate = Path(directory) / "student.pfx"
            certificate.touch()
            shell = self.shell(cert_file=str(certificate), dc_ip="192.0.2.10")
            shell.do_certipy_auth("")
            self.assertEqual(shell.run.call_args.args[0], [
                "certipy-ad", "auth", "-pfx", str(certificate.resolve()), "-domain", "lab.htb",
                "-username", "student", "-dc-ip", "192.0.2.10",
            ])
            self.assertEqual(shell.run.call_args.kwargs["cwd"], shell.results_dir)

    def test_certipy_auth_refuses_missing_certificate(self):
        shell = self.shell(cert_file="missing-fixture-certificate.pfx")
        with contextlib.redirect_stdout(io.StringIO()):
            shell.do_certipy_auth("")
        shell.run.assert_not_called()

    def test_certipy_auth_requires_certificate(self):
        shell = self.shell(hash="a" * 32)
        with contextlib.redirect_stdout(io.StringIO()):
            shell.do_certipy_auth("")
        shell.run.assert_not_called()

    def test_hash_normalization_rejects_malformed_material(self):
        for value in ("short", "g" * 32, "a" * 32 + ":extra:parts", "a" * 32 + ":"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                _ntlm_pair(value)
        self.assertEqual(_ntlm_pair(":" + "a" * 32), _ntlm_pair("a" * 32))

    def test_invalid_hash_does_not_launch_or_echo_material(self):
        shell = self.shell(hash="malformed-fixture-secret", dc_ip="192.0.2.10")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            shell.do_secrets_dump_hashfile("")
        shell.run.assert_not_called()
        self.assertNotIn("malformed-fixture-secret", output.getvalue())

    def test_ldap_tools_use_password_option_for_lm_nt_hash(self):
        for method_name in ("do_ldapdomaindump", "do_adidnsdump"):
            with self.subTest(method=method_name):
                shell = self.shell(hash="a" * 32, dc_ip="192.0.2.10")
                getattr(shell, method_name)("")
                command = shell.run.call_args.args[0]
                self.assertEqual(command[command.index("-p") + 1], _ntlm_pair("a" * 32))
                self.assertNotIn("--hashes", command)

    def test_wmiexec_collects_password_before_detached_launch(self):
        shell = self.shell(addr="192.0.2.10")
        with patch("ActiveDirectory.ad.getpass", return_value="fixture:p@ssword") as prompt:
            shell.do_wmiexec("")
        prompt.assert_called_once()
        shell.run.assert_called_once_with([
            "impacket-wmiexec", "lab.htb/student:fixture:p@ssword@192.0.2.10",
        ])

    def test_wmiexec_passes_hashes_without_password_prompt(self):
        shell = self.shell(addr="192.0.2.10", hash="a" * 32)
        with patch("ActiveDirectory.ad.getpass") as prompt:
            shell.do_wmiexec("")
        prompt.assert_not_called()
        shell.run.assert_called_once_with([
            "impacket-wmiexec", "lab.htb/student@192.0.2.10", "-hashes", _ntlm_pair("a" * 32),
        ])

    def test_certipy_find_collects_password_before_detached_launch(self):
        shell = self.shell()
        with patch("ActiveDirectory.ad.getpass", return_value="fixture-password") as prompt:
            shell.do_certipy_find("")
        prompt.assert_called_once()
        command = shell.run.call_args.args[0]
        self.assertEqual(command[command.index("-p") + 1], "fixture-password")
        self.assertNotIn("-dc-ip", command)

    def test_file_producers_use_category_working_directory(self):
        shell = self.shell(hash="a" * 32, service="cifs", target_name="dc.lab.htb")
        shell.do_get_tgt("")
        self.assertEqual(shell.run.call_args.kwargs["cwd"], shell.results_dir)
        shell.do_get_st("")
        self.assertEqual(shell.run.call_args.kwargs["cwd"], shell.results_dir)
        shell.do_bloodhound("")
        self.assertEqual(shell.run.call_args.kwargs["cwd"], shell.results_dir)


class RelayStorageTests(unittest.TestCase):
    def test_explicit_target_validation_keeps_single_targets(self):
        for value in ("192.0.2.10", "192.0.2.0/24", "dc.lab.htb", "smb://dc.lab.htb"):
            with self.subTest(value=value):
                self.assertEqual(_relay_target(value), value)
        self.assertEqual(_relay_target("2001:db8::1"), "smb://[2001:db8::1]")

    def test_rejects_empty_control_malformed_and_host_bit_networks(self):
        for value in ("", " ", "\n192.0.2.10", "dc\nother", "dc\tother", "dc other",
                      "192.0.2.10/24", "999.1.2.3", "-option", "smb://user:pass@host",
                      "smb://host/share", "smb://host:445", "http://host", "*.lab.htb"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                _relay_target(value)

    def test_atomic_snapshot_refuses_existing_destination(self):
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "targets.txt"
            _publish_targets(destination, ["192.0.2.10", "dc.lab.htb"])
            self.assertEqual(destination.read_text(), "192.0.2.10\ndc.lab.htb\n")
            with self.assertRaises(FileExistsError):
                _publish_targets(destination, ["192.0.2.20"])
            self.assertEqual(destination.read_text(), "192.0.2.10\ndc.lab.htb\n")
            self.assertFalse(list(Path(directory).glob(".relay-targets-*.tmp")))

    def shell(self, directory, **overrides):
        settings = dict(network="192.0.2.0/24", interface="eth0", targets_input_file="",
                        targets_file=str(Path(directory) / "targets.txt"), results_dir=Path(directory))
        settings.update(overrides)
        return subject(ADHacking, **settings)

    def test_target_snapshot_cannot_escape_category(self):
        with tempfile.TemporaryDirectory() as directory:
            shell = self.shell(directory, targets_file=str(Path(directory).parent / "outside.txt"))
            with contextlib.redirect_stdout(io.StringIO()), patch("builtins.input") as prompt:
                shell.do_ntlmsmb_relay("")
            prompt.assert_not_called()
            shell.run.assert_not_called()

    def test_existing_target_file_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "targets.txt"
            target.write_text("fixture-preserved")
            shell = self.shell(directory)
            with contextlib.redirect_stdout(io.StringIO()), patch("builtins.input") as prompt:
                shell.do_ntlmsmb_relay("")
            prompt.assert_not_called()
            shell.run.assert_not_called()
            self.assertEqual(target.read_text(), "fixture-preserved")

    def test_invalid_input_launches_nothing_and_creates_no_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            shell = self.shell(directory)
            with contextlib.redirect_stdout(io.StringIO()), patch("builtins.input", return_value="dc\nother"):
                shell.do_ntlmsmb_relay("")
            shell.run.assert_not_called()
            self.assertFalse((Path(directory) / "targets.txt").exists())

    def test_read_only_input_is_preserved_when_a_line_is_invalid(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "existing-list.txt"
            original = "192.0.2.10\n*.lab.htb\n"
            source.write_text(original)
            shell = self.shell(directory, targets_input_file=str(source))
            with contextlib.redirect_stdout(io.StringIO()), patch("builtins.input") as prompt:
                shell.do_ntlmsmb_relay("")
            prompt.assert_not_called()
            shell.run.assert_not_called()
            self.assertEqual(source.read_text(), original)
            self.assertFalse((Path(directory) / "targets.txt").exists())

    def test_implicit_network_expansion_is_rejected_before_prompt(self):
        with tempfile.TemporaryDirectory() as directory:
            shell = self.shell(directory, network="192.0.2.10/24")
            with contextlib.redirect_stdout(io.StringIO()), patch("builtins.input") as prompt:
                shell.do_ntlmsmb_relay("")
            prompt.assert_not_called()
            shell.run.assert_not_called()


class AdapterInitializationTests(unittest.TestCase):
    def test_constructor_specific_settings_are_initialized(self):
        with tempfile.TemporaryDirectory() as directory:
            def base_init(instance, *args, **kwargs):
                instance.resultsPath = directory + os.sep
            for shell_type in (WebHacking, OsintShell, PassiveIGShell, ADHacking):
                with self.subTest(shell=shell_type.__name__), \
                     patch.object(BaseShell, "__init__", base_init), \
                     patch.object(shell_type, "add_settable"), \
                     patch.object(shell_type, "do_help"):
                    shell = shell_type()
                    self.assertTrue(Path(shell.resultsPath).is_dir())
                    if shell_type is ADHacking:
                        self.assertEqual(shell.wordlist, "")
                        self.assertEqual(shell.cert_file, "")


if __name__ == "__main__":
    unittest.main()
