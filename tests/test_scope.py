# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Scope enforcement: decisions on argv only, no external tool is launched."""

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
from unittest.mock import Mock, patch

from utils import run_task as rt
from utils import scope

SCOPE = """
schema_version: 1
engagement:
  lab_id: "fixture-lab"
  expires_at: "2999-01-01T00:00:00Z"
network:
  vpn_interface: tun0
  allowed_targets: ["192.0.2.0/28", "2001:db8::/64"]
  allowed_domains: ["lab.htb", "*.apps.lab.htb"]
  allowed_bssids: ["02:00:00:00:00:01"]
"""


class ScopeCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.file = self.root / "scope.yaml"
        self.file.write_text(SCOPE, encoding="utf-8")
        environment = patch.dict(os.environ, {"NETSPION_SCOPE_FILE": str(self.file)})
        environment.start()
        self.addCleanup(environment.stop)

    def replace(self, old, new):
        self.assertIn(old, SCOPE)
        self.file.write_text(SCOPE.replace(old, new), encoding="utf-8")

    def allowed(self, *argv):
        scope.enforce(list(argv), self.root)

    def blocked(self, *argv, reason=""):
        with self.assertRaisesRegex(scope.ScopeError, reason):
            scope.enforce(list(argv), self.root)


class ScopeFileTests(ScopeCase):
    def test_missing_file_blocks_targets_but_not_local_tools(self):
        self.file.unlink()
        self.blocked("nmap", "192.0.2.1", reason="No scope file")
        self.allowed("hashcat", "--show", "hashes.txt")
        self.allowed("nc", "-l", "-p", "4444")

    def test_expired_scope_blocks(self):
        self.replace("2999-01-01T00:00:00Z", "2020-01-01T00:00:00Z")
        self.blocked("nmap", "192.0.2.1", reason="expired")

    def test_changes_apply_without_restart(self):
        self.allowed("whois", "lab.htb")
        self.replace('"lab.htb", ', "")
        self.blocked("whois", "lab.htb")

    def test_invalid_files_fail_closed(self):
        for old, new in (
            ("schema_version: 1", "schema_version: 2"), ('"fixture-lab"', '"REPLACE_WITH_MACHINE_OR_LAB_ID"'),
            ('"2999-01-01T00:00:00Z"', '"someday"'), ("192.0.2.0/28", "192.0.2.5/28"),
            ("192.0.2.0/28", "0.0.0.0/0"), ("192.0.2.0/28", "lab.htb"), ("allowed_targets", "allowed_target"),
            ('"lab.htb"', '"*"'), ('"lab.htb"', '"http://lab.htb"'), ("02:00:00:00:00:01", "any"),
            ("schema_version: 1", "schema_version: ["), ("schema_version: 1", "schema_version: " + "[" * 5000),
            # Written out, a few lines like these would fill the memory.
            ('"fixture-lab"', "[&a [1, 1], &b [*a, *a], [*b, *b]]"), ("vpn_interface: tun0", "vpn_interface: {a: 1}"),
        ):
            with self.subTest(new=new):
                self.replace(old, new)
                self.blocked("nmap", "192.0.2.1", reason="Scope file")

    def test_published_example_is_well_formed(self):
        example = (scope.PROJECT_ROOT / "DOCS" / "engagement-scope.example.yaml").read_text(encoding="utf-8")
        self.file.write_text(example, encoding="utf-8")
        with self.assertRaisesRegex(scope.ScopeError, "lab_id"):
            scope.load_scope()
        self.file.write_text(example.replace("REPLACE_WITH_MACHINE_OR_LAB_ID", "fixture"), encoding="utf-8")
        self.assertEqual(scope.load_scope().lab_id, "fixture")


class TargetTests(ScopeCase):
    def test_addresses(self):
        for target in ("192.0.2.1", "192.0.2.0/28", "192.0.2.4/30", "2001:db8::5"):
            with self.subTest(target=target):
                self.allowed("nmap", "-sV", target)
        # A host address with a prefix sweeps its whole network.
        for target in ("192.0.2.16", "192.0.2.0/24", "192.0.2.1/24", "192.0.2.1-20", "192.0.2.1,198.51.100.1",
                       "192.0.2.1 198.51.100.1", "3221225985", "::ffff:198.51.100.1", "lab.htb/24", ""):
            with self.subTest(target=target):
                self.blocked("nmap", "-sV", target)

    def test_domains_are_exact_unless_wildcarded(self):
        for name in ("lab.htb", "LAB.htb.", "web.apps.lab.htb"):
            with self.subTest(name=name):
                self.allowed("whois", name)
        for name in ("www.lab.htb", "apps.lab.htb", "evillab.htb", "lab.htb.example", "x.example,web.apps.lab.htb"):
            with self.subTest(name=name):
                self.blocked("whois", name)

    def test_urls(self):
        for url in ("http://lab.htb/a?b=1", "https://192.0.2.1:8443/", "http://[2001:db8::5]/",
                    "lab.htb:8080/path", "http://FUZZ.apps.lab.htb/"):
            with self.subTest(url=url):
                self.allowed("nuclei", "-u", url)
        for url in ("http://lab.htb@198.51.100.1/", "http://198.51.100.1\\@lab.htb/", "http://198.51.100.1/lab.htb",
                    "192.0.2.1/16", "http://lab.htb/,http://198.51.100.1/", "http://lab.htb\n", "http://[bad/"):
            with self.subTest(url=url):
                self.blocked("nuclei", "-u", url)

    def test_target_and_request_files(self):
        targets, request = self.root / "urls.txt", self.root / "request.txt"
        targets.write_text("lab.htb\nhttp://192.0.2.2/\n")
        self.allowed("httpx-toolkit", "-l", "urls.txt")
        targets.write_text("lab.htb\n198.51.100.1\n")
        self.blocked("httpx-toolkit", "-l", "urls.txt")
        self.blocked("httpx-toolkit", "-l", "missing.txt", reason="missing")
        request.write_bytes(b"GET / HTTP/1.1\r\nHost: lab.htb:8080\r\n\r\n")
        self.allowed("sqlmap", "-r", str(request), "--batch")
        for content in ("GET / HTTP/1.1\nHost: example.com\n\n", "GET / HTTP/1.1\n\n",
                        "GET http://example.com/ HTTP/1.1\nHost: lab.htb\n\n",
                        "GET / HTTP/1.1\nHost: lab.htb\nhost: example.com\n\n"):
            with self.subTest(content=content):
                request.write_text(content)
                self.blocked("sqlmap", "-r", str(request))

    def test_options_cannot_smuggle_targets(self):
        self.blocked("nmap", "192.0.2.1", "-iLtargets.txt", reason="does not cover")
        self.blocked("nmap", "-iL/tmp/targets", reason="does not cover")
        # In current gobuster -d is a delay, so it must not count as the target.
        self.blocked("gobuster", "dns", "-d", "lab.htb", "-w", "w", reason="does not cover")
        self.allowed("gobuster", "dns", "--domain", "lab.htb", "-w", "w")
        self.allowed("sqlmap", "-u", "http://lab.htb/?id=1", "--batch", "-D", "lab database", "--dump-all", "--hostname")
        for option in ("--url=http://example.com", "--ur=http://example.com", "-uhttp://example.com", "-m", "--crawl=2"):
            with self.subTest(option=option):
                self.blocked("sqlmap", "-u", "http://lab.htb/", option)

    def test_hand_edited_commands(self):
        for argv in (("nmap", "-Pn", "-T4", "-p80,443", "-pU:53,T:1-100", "--max-retries=2", "--open", "192.0.2.1"),
                     ("ffuf", "-u", "http://lab.htb/FUZZ", "-w", "w", "-mc", "200,301", "-H", "X-Test: 1", "-ac"),
                     ("gobuster", "dir", "--url=http://lab.htb/", "-w", "w", "-x", "php", "-k"),
                     ("katana", "-u", "http://lab.htb/", "-fs", "fqdn"), ("nuclei", "-u", "http://lab.htb/", "-tags", "cve"),
                     ("nslookup", "-type=mx", "lab.htb"), ("dig", "lab.htb", "MX", "+short")):
            with self.subTest(argv=argv):
                self.allowed(*argv)
        ok = "http://lab.htb/"
        for argv in (("nmap", "-iR", "5", "192.0.2.1"), ("nmap", "-D", "198.51.100.1", "192.0.2.1"),
                     ("nmap", "--proxies", "http://192.0.2.1", "192.0.2.1"), ("nmap", "-p80", "198.51.100.1"),
                     ("nmap", "--script-args", "newtargets", "192.0.2.1"), ("nmap", "-sI", "192.0.2.2", "192.0.2.1"),
                     ("nmap", "--exclude", "--iL=x", "198.51.100.1"),
                     ("gobuster", "dir", "--url=http://example.com/", "-w", "w"),
                     ("gobuster", "dns", "--domain", "lab.htb", "-c", "--domain=example.com", "-w", "w"),
                     ("wpscan", "--url", ok, "-e", "--url=http://example.com/"), ("wpscan", "--url", ok, "-e", "--ur=example.com"),
                     ("wpscan", "--url", ok, "-P", "w"), ("wpscan", "--url", ok, "--proxy", "http://example.com"),
                     ("ffuf", "-u", ok, "-input-cmd", "id"), ("ffuf", "-u", ok, "-x", "http://example.com"),
                     ("ffuf", "-u", ok, "-H", "-u", "http://example.com/"), ("katana", "-u", ok, "-fs", "rdn"),
                     ("katana", "-u", ok, "-ns"), ("nuclei", "-u", ok, "-l", "hosts.txt"),
                     ("nuclei", "-u", ok, "-u", "http://example.com"), ("dnsrecon", "-d", "lab.htb", "-r", "198.51.100.0/24")):
            with self.subTest(argv=argv):
                self.blocked(*argv)

    def test_refused_options_are_named_only_when_no_secret_can_be_attached(self):
        self.blocked("nmap", "--proxies", "x", "192.0.2.1", reason="option --proxies")
        self.blocked("ffuf", "-u", "http://lab.htb/", "-x", "p", reason="option -x")
        with self.assertRaises(scope.ScopeError) as caught:
            scope.enforce(["hydra", "-l", "u", "-pfixturesecret", "192.0.2.1", "ssh"], self.root)
        self.assertNotIn("fixturesecret", str(caught.exception))

    def test_interfaces_and_radios(self):
        self.allowed("responder", "-I", "tun0", "-Pv")
        self.blocked("responder", "-I", "eth0", "-Pv", reason="vpn_interface")
        self.allowed("aireplay-ng", "-0", "0", "-a", "02:00:00:00:00:01", "wlan0")
        self.blocked("aireplay-ng", "-0", "0", "-a", "02:00:00:00:00:02", "wlan0", reason="BSSID")

    def test_unknown_tools_need_a_recognizable_target_in_scope(self):
        self.allowed("curl", "http://lab.htb/")
        self.allowed("/opt/tool", "--rhost=192.0.2.1:80")
        for argv in (("curl", "http://example.com/"), ("curl", "http://lab.htb", "198.51.100.1:80"),
                     ("curl", "example.com"), ("bash", "-c", "nmap 198.51.100.1"), ("sudo", "nmap", "198.51.100.1"),
                     ("msfconsole", "-x", "use x;run"), ("python3", "script.py")):
            with self.subTest(argv=argv):
                self.blocked(*argv)

    def test_messages_never_contain_secrets(self):
        for argv in (("impacket-psexec", "LAB/user:fixture-secret@198.51.100.1", "-k"),
                     ("nuclei", "-u", "http://user:fixture-secret@example.com/"),
                     ("crackmapexec", "smb", "192.0.2.1", "--pass=fixture-secret"),
                     ("certipy-ad", "find", "-u", "user@example.com", "-p", "fixture-secret")):
            with self.subTest(tool=argv[0]), self.assertRaises(scope.ScopeError) as caught:
                scope.enforce(list(argv), self.root)
            self.assertNotIn("fixture-secret", str(caught.exception))


class LaunchBoundaryTests(ScopeCase):
    def test_blocked_command_creates_no_process_or_files(self):
        with patch.object(rt, "DEFAULT_RESULTS_ROOT", self.root / "results"), \
             patch.object(rt.subprocess, "Popen") as popen, patch.object(rt.subprocess, "run") as run:
            for launch in (rt.runBackground, rt._start_background, rt.normalShell, rt.progress):
                with self.subTest(launch=launch.__name__), self.assertRaises(rt.ScopeError):
                    launch(["nmap", "198.51.100.1"])
            with self.assertRaises(rt.ScopeError):
                rt._start_worker(["nmap", "198.51.100.1"], mode="terminal")
            popen.assert_not_called()
            run.assert_not_called()
        self.assertFalse((self.root / "results").exists())


SHELLS = [("ActiveDirectory.ad", "ADHacking"), ("InformationGathering.active_info", "ActiveIGShell"),
          ("InformationGathering.passive_info", "PassiveIGShell"), ("WebHacking.web", "WebHacking"),
          ("Wifi.wifi", "WifiShell"), ("Passwords.password_crack", "PasswordCrackingShell"),
          ("Exploitation.exploitation", "ExploitationShell"), ("Osint.osint", "OsintShell"),
          ("PostExploitation.postexploitation", "PostExploitationShell"), ("Evasion.evasion", "EvasionShell")]
# UI only, or a stateful AP/portal transaction covered by its own tests.
SKIPPED = {"do_csharp_bypass", "do_rogueAPAttack", "do_cpAttack", "do_stop_rogue_ap", "do_restore_network",
           "do_cleanup_portals"}


class AdapterCoverageTests(ScopeCase):
    """Every command an adapter builds must be understood by the policy."""

    def commands(self, *, host, address, bssid, interface):
        files = {name: self.root / name for name in ("words.txt", "cap.cap", "cert.pfx")}
        for path in files.values():
            path.touch()
        request = self.root / "request.txt"
        request.write_text(f"GET / HTTP/1.1\nHost: {host}\n\n")
        relay = self.root / "relay-in.txt"
        relay.write_text(address + "\n")
        settings = dict(
            url=f"http://{host}/", domain=host, network=address, addr=address, dc_ip=address, target_name=host,
            target_path=f"//{address}/share", target=address, lhost="127.0.0.1", interface=interface,
            user="user", target_user="user", target_pass="secret", hash="a" * 32, service="cifs",
            wordlist=str(files["words.txt"]), wordfile=str(files["words.txt"]), capfile=str(files["cap.cap"]),
            cert_file=str(files["cert.pfx"]), hash_file="hashes.txt", request_file=str(request),
            targets_input_file=str(relay), git_repo=str(self.root), search_query="fixture", output_format="raw",
            artifact_sha256="a" * 64, adapter="wlan0", wifi_bssid=bssid, channel="6", wpa_type="2",
            cookies="a=b", bodyData="x=1", log_level="2", port="2222")
        results = []
        for number, (module, name) in enumerate(SHELLS):
            with patch.object(rt, "DEFAULT_RESULTS_ROOT", self.root / f"results-{address[-1]}-{number}"):
                shell = getattr(importlib.import_module(module), name)()
                for key, value in settings.items():
                    if hasattr(shell, key):
                        setattr(shell, key, value)
                shell.perror = Mock()
                for method in sorted(m for m in vars(type(shell)) if m.startswith("do_") and m not in SKIPPED):
                    shell.run = Mock(return_value=SimpleNamespace(task_id="fixture"))
                    argument = "12345" if method == "do_searchsploit_mirror" else ""
                    getattr(shell, method)(argument)
                    results += [(f"{name}.{method}", call) for call in shell.run.call_args_list]
        return results

    def collect(self, **targets):
        with contextlib.redirect_stdout(io.StringIO()), patch("webbrowser.open"), \
             patch("builtins.input", return_value="LOCAL"), patch("utils.logger._LOG", Mock()):
            return self.commands(**targets)

    def verdicts(self, commands):
        for name, call in commands:
            argv = [str(part) for part in call.args[0]]
            try:
                scope.enforce(argv, call.kwargs.get("cwd") or self.root)
                yield name, argv, None
            except scope.ScopeError as exc:
                yield name, argv, str(exc)

    def test_in_scope_commands_pass_and_out_of_scope_commands_do_not(self):
        inside = self.collect(host="lab.htb", address="192.0.2.1", bssid="02:00:00:00:00:01", interface="tun0")
        self.assertGreater(len(inside), 90)
        refused = {name: why for name, _, why in self.verdicts(inside) if why}
        self.assertEqual(refused, {})
        self.assertEqual(sum("crowbar" in name for name, _ in inside), 2)

        outside = self.collect(host="example.com", address="198.51.100.7", bssid="02:00:00:00:00:02", interface="eth0")
        leaked = {name for name, argv, why in self.verdicts(outside)
                  if not why and not scope._is_local(scope._tool_name(argv[0]), argv)}
        self.assertEqual(leaked, set())
        local = {scope._tool_name(argv[0]) for _, argv, why in self.verdicts(outside) if not why}
        local.discard(scope._tool_name(sys.executable))
        self.assertLessEqual(local, scope.LOCAL_TOOLS | {"nc", "msfconsole", "sudo", "find", "net"})


if __name__ == "__main__":
    unittest.main()
