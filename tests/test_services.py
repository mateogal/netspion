# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Service-layer planners: argv construction and validation without cmd2.

These exercise the shared layer the CLI and the web dashboard both consume. No
external security tool is launched; planners only build argv lists.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from services import REGISTRY
from services.active_info import MODULE
from services.base import ToolInputError
from utils.run_task import redact_command
from utils.validation import safe_filename

ROOT = Path("/lab/results/Active-IG")


def plan(action, params):
    return MODULE.actions[action].plan(params, ROOT)


class RegistryTests(unittest.TestCase):
    def test_module_is_registered_with_actions(self):
        self.assertIs(REGISTRY["active_info"], MODULE)
        for name in ("host_discover", "service_scan", "nslookup_dig", "gitleaks"):
            self.assertIn(name, MODULE.actions)

    def test_network_is_a_required_parameter(self):
        network = next(p for p in MODULE.params if p.name == "network")
        self.assertTrue(network.required)


class NmapPlannerTests(unittest.TestCase):
    def test_service_scan_builds_expected_argv(self):
        commands = plan("service_scan", {"network": "10.10.10.0/24", "rate": "1000", "ports": "top-1000"})
        self.assertEqual(len(commands), 1)
        safe = safe_filename("10.10.10.0/24")
        self.assertEqual(commands[0].argv, [
            "nmap", "-v", "--reason", "--stats-every", "10s", "--min-rate", "1000",
            "-sV", "--version-intensity", "9",
            "10.10.10.0/24", "-oA", str(ROOT / f"serviceScan_{safe}"), "--webxml",
        ])
        self.assertIsNone(commands[0].save_path)

    def test_explicit_ports_are_added_but_top_1000_sentinel_is_not(self):
        with_ports = plan("syn_port_scan", {"network": "10.0.0.1", "ports": "22,80,443"})[0].argv
        self.assertEqual(with_ports[with_ports.index("-p") + 1], "22,80,443")
        default_ports = plan("syn_port_scan", {"network": "10.0.0.1", "ports": "top-1000"})[0].argv
        self.assertNotIn("-p", default_ports)

    def test_empty_rate_omits_min_rate(self):
        argv = plan("tcp_port_scan", {"network": "10.0.0.1", "rate": ""})[0].argv
        self.assertNotIn("--min-rate", argv)

    def test_missing_network_raises_tool_input_error(self):
        with self.assertRaises(ToolInputError):
            plan("service_scan", {"network": "  "})

    def test_control_characters_in_network_are_rejected(self):
        with self.assertRaises(ToolInputError):
            plan("service_scan", {"network": "10.0.0.1\n-oX"})


class HostDiscoverTests(unittest.TestCase):
    def test_default_mode_uses_ping_sweep(self):
        argv = plan("host_discover", {"network": "10.0.0.0/24"})[0].argv
        self.assertEqual(argv[:7], ["nmap", "-v", "--reason", "--stats-every", "10s", "-sn", "-PS"])

    def test_fragment_mode_requires_valid_mtu(self):
        argv = plan("host_discover", {"network": "10.0.0.0/24", "pkt_fragment": "Yes", "mtu": "24"})[0].argv
        self.assertEqual(argv[argv.index("--mtu") + 1], "24")
        self.assertIn("-p-", argv)

    def test_fragment_mode_rejects_bad_mtu(self):
        for bad in ("", "7", "nine", "65536"):
            with self.subTest(mtu=bad), self.assertRaises(ToolInputError):
                plan("host_discover", {"network": "10.0.0.0/24", "pkt_fragment": "Yes", "mtu": bad})


class DnsAndGitleaksTests(unittest.TestCase):
    def test_nslookup_dig_emits_two_commands_sharing_a_domain_log_dir(self):
        commands = plan("nslookup_dig", {"domain": "lab.htb"})
        self.assertEqual([c.argv[0] for c in commands], ["nslookup", "dig"])
        expected_dir = str(ROOT / safe_filename("lab.htb")) + os.sep
        self.assertEqual({c.save_path for c in commands}, {expected_dir})

    def test_gitleaks_reports_into_category_dir(self):
        argv = plan("gitleaks", {"git_repo": "/tmp/repo"})[0].argv
        self.assertEqual(argv[:6], ["gitleaks", "detect", "-v", "--redact", "-s", "/tmp/repo"])
        self.assertEqual(Path(argv[-1]).name, f"gitleaks_{safe_filename('/tmp/repo')}.json")


class EvasionPlannerTests(unittest.TestCase):
    def test_waf_detector_writes_into_category(self):
        from services.evasion import MODULE as EV
        argv = EV.actions["waf_detector"].plan({"url": "http://web.htb"}, ROOT)[0].argv
        self.assertEqual(argv[:2], ["wafw00f", "http://web.htb"])
        self.assertEqual(Path(argv[-1]), ROOT / "wafw00f.json")

    def test_lb_detector_requires_domain(self):
        from services.evasion import MODULE as EV
        with self.assertRaises(ToolInputError):
            EV.actions["lb_detector"].plan({"domain": ""}, ROOT)


class PassiveInfoPlannerTests(unittest.TestCase):
    def test_whois_uses_per_domain_log_dir(self):
        from services.passive_info import MODULE as PI
        command = PI.actions["whois"].plan({"domain": "lab.htb"}, ROOT)[0]
        self.assertEqual(command.argv, ["whois", "lab.htb"])
        self.assertEqual(command.save_path, str(ROOT / safe_filename("lab.htb")) + os.sep)

    def test_theharvester_builds_full_argv(self):
        from services.passive_info import MODULE as PI
        argv = PI.actions["theharvester"].plan({"domain": "lab.htb", "limit": "500"}, ROOT)[0].argv
        self.assertEqual(argv[:5], ["theHarvester", "-d", "lab.htb", "-l", "500"])
        self.assertEqual(argv[-2:], ["-b", "all"])


class OsintPlannerTests(unittest.TestCase):
    def mod(self):
        from services.osint import MODULE as OS
        return OS

    def test_amass_passive_argv(self):
        argv = self.mod().actions["amass"].plan({"domain": "lab.htb"}, ROOT)[0].argv
        self.assertEqual(argv[:5], ["amass", "enum", "-passive", "-d", "lab.htb"])
        self.assertIn("-rigid", argv)  # otherwise Amass widens the scope

    def test_httpx_url_vs_file(self):
        url_argv = self.mod().actions["httpx"].plan({"domain": "lab.htb"}, ROOT)[0].argv
        self.assertEqual(url_argv[:3], ["httpx-toolkit", "-u", "lab.htb"])
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "subs.txt"
            source.touch()
            file_argv = self.mod().actions["httpx"].plan({"urls_file": str(source)}, ROOT)[0].argv
            self.assertEqual(file_argv[:3], ["httpx-toolkit", "-l", str(source)])

    def test_httpx_missing_file_raises(self):
        with self.assertRaises(ToolInputError):
            self.mod().actions["httpx"].plan({"urls_file": "nope-missing.txt"}, ROOT)

    def test_dns_enum_defaults_wordlist(self):
        command = self.mod().actions["dns_enum"].plan({"domain": "lab.htb"}, ROOT)[0]
        argv = command.argv
        self.assertEqual(command.cwd, ROOT)  # it writes <domain>_ips.txt there
        self.assertEqual(argv[argv.index("-f") + 1], "/usr/share/dnsenum/dns.txt")
        self.assertNotIn("--enum", argv)  # would query whole network ranges
        self.assertNotIn("<redacted>", redact_command(argv))

    def test_binary_names_and_output_options_of_kali_packages(self):
        gau = self.mod().actions["gau"].plan({"domain": "lab.htb"}, ROOT)[0].argv
        self.assertEqual(gau[0], "getallurls")
        findomain = self.mod().actions["findomain"].plan({"domain": "lab.htb"}, ROOT)[0].argv
        self.assertEqual(findomain[:4], ["findomain", "-t", "lab.htb", "-u"])  # its -o takes no file

    def test_gitleaks_never_prints_the_secrets_it_finds(self):
        for name in ("active_info", "web"):
            argv = REGISTRY[name].actions["gitleaks"].plan({"git_repo": "."}, ROOT)[0].argv
            self.assertIn("--redact", argv)

    def test_full_recon_launches_five_tools(self):
        commands = self.mod().actions["full_recon"].plan({"domain": "lab.htb"}, ROOT)
        self.assertEqual([c.argv[0] for c in commands],
                         ["amass", "assetfinder", "sublist3r", "dnsenum", "getallurls"])


class NmapScriptTests(unittest.TestCase):
    def test_port_shorthands_and_timing(self):
        from services.active_info import MODULE
        plan = lambda **params: MODULE.actions["syn_port_scan"].plan({"network": "192.0.2.1", **params}, ROOT)[0].argv
        self.assertIn("-p-", plan(ports="all"))
        self.assertEqual(plan(ports="top-100")[6:8], ["--top-ports", "100"])
        self.assertNotIn("-p", plan(ports="top-1000"))
        self.assertLessEqual({"-T2", "-Pn", "--max-retries"}, set(plan(speed="2", skip_ping="Yes", max_retries="1")))
        with self.assertRaises(ToolInputError):
            plan(ports="top-x")

    def test_script_selections_leave_out_disruptive_categories(self):
        from services.active_info import MODULE
        for action, excluded in (("vuln_scan", "dos"), ("nse_http", "dos or brute"), ("nse_all", "broadcast")):
            with self.subTest(action=action):
                argv = MODULE.actions[action].plan({"network": "192.0.2.1"}, ROOT)[0].argv
                self.assertRegex(argv[argv.index("--script") + 1], rf"and not \(?{excluded}\)?$")


class WebPlannerTests(unittest.TestCase):
    def argv(self, action, **params):
        from services.web import MODULE as WEB
        return WEB.actions[action].plan({"url": "http://web.htb", **params}, ROOT)[0].argv

    def test_commix_preserves_multiline_body_and_option_order(self):
        body = " a=1\r\nb=2 "
        self.assertEqual(self.argv("commix", log_level="2", cookies="s=1", bodyData=body), [
            "commix", "-u", "http://web.htb", "--batch", "--ignore-stdin", "--level", "2", "--cookie", "s=1",
            "--data", body, "--output-dir=" + str(ROOT) + os.sep])

    def test_professional_options(self):
        self.assertEqual(self.argv("fuzzing_url_params", wordlist="w", extensions=".php, bak", req_rate="5")[2:4],
                         ["http://web.htb/FUZZ", "-w"])
        self.assertIn(".php,.bak", self.argv("fuzzing_url_params", wordlist="w", extensions=".php, bak"))
        self.assertIn("php,bak", self.argv("find_url_directories", wordlist="w", extensions=".php, bak"))
        self.assertIn("-ni", self.argv("nuclei", callbacks="No"))
        self.assertNotIn("-ni", self.argv("nuclei"))
        # Katana's own default would crawl every subdomain.
        for action in ("katana", "jsanalyze"):
            argv = self.argv(action)
            self.assertEqual(argv[argv.index("-fs") + 1], "fqdn")
        for name, value in (("threads", "0"), ("threads", "x"), ("header", "no-colon"), ("insecure", "maybe")):
            with self.subTest(name=name), self.assertRaises(ToolInputError):
                self.argv("find_url_directories", wordlist="w", **{name: value})

    def test_secret_options_are_redacted(self):
        for action, params in (("nuclei", {"header": "Authorization: fixture-secret"}), ("wpscan", {"api_token": "fixture-secret"}),
                               ("httpx", {"header": "X: fixture-secret"})):
            self.assertNotIn("fixture-secret", str(redact_command(self.argv(action, **params))))
        for command in (["ffuf", "-b", "s=fixture-secret"], ["gobuster", "dir", "--cookies", "fixture-secret"],
                        ["gobuster", "dir", "-P", "fixture-secret"], ["whatweb", "-c", "fixture-secret"],
                        ["wpscan", "--http-auth=u:fixture-secret"], ["katana", "-headers", "fixture-secret"]):
            self.assertNotIn("fixture-secret", str(redact_command(command)))
        self.assertIn("all", redact_command(["theHarvester", "-b", "all"]))

    def test_wpscan_cookie_is_optional(self):
        self.assertNotIn("--cookie-string", self.argv("wpscan"))
        argv = self.argv("wpscan", cookies="s=1")
        self.assertEqual(redact_command(argv)[argv.index("--cookie-string") + 1], "<redacted>")
        self.assertEqual(argv[argv.index("--cookie-string") + 1], "s=1")

    def test_wordlist_tools_require_wordlist(self):
        for action in ("find_url_directories", "fuzzing_url_params"):
            with self.subTest(action=action), self.assertRaises(ToolInputError):
                self.argv(action)


if __name__ == "__main__":
    unittest.main()
