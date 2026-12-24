# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Active Information Gathering — thin cmd2 adapter over ``services.active_info``.

The shell only collects parameters and renders help; validation and argv
construction live in the shared service layer so the web dashboard reuses them.
"""

from __future__ import annotations

import platform

import cmd2
from cmd2 import with_default_category

from services.active_info import MODULE
from utils.base_shell import BaseShell

PLATFORM_SYSTEM = platform.system()


@with_default_category("Main commands")
class ActiveIGShell(BaseShell):
    service_module = MODULE

    def __init__(self):
        super().__init__("Active-IG", "Active Information Gathering")
        self.network = ""
        self.domain = ""
        self.pkt_fragment = "No"
        self.git_repo = ""
        self.ports = "top-1000"
        self.rate = "1000"
        self.add_settable(cmd2.Settable("network", str, "Target network (192.168.1.0/24)", self))
        self.add_settable(cmd2.Settable("domain", str, "Target domain", self))
        self.add_settable(cmd2.Settable("pkt_fragment", str, "Nmap fragment mode", self, choices=["Yes", "No"]))
        self.add_settable(cmd2.Settable("git_repo", str, "Git repo path", self, completer=cmd2.Cmd.path_complete))
        self.add_settable(cmd2.Settable("ports", str, "Port range or top-1000", self))
        self.add_settable(cmd2.Settable("rate", str, "Nmap rate limiting", self))
        self.do_help("-v")

    # ── Nmap discovery / scans ────────────────────────────────────────
    def do_host_discover(self, arg):
        "Nmap host discovery"
        if not self.network:
            self.perror("Required parameter is empty: network")
            return
        extra = {}
        if self.pkt_fragment == "Yes":
            extra["mtu"] = input("MTU (multiple of 8): ")
        self.run_action("host_discover", **extra)

    def do_syn_port_scan(self, arg):
        "Nmap SYN scan (stealth + fast)"
        self.run_action("syn_port_scan")

    def do_tcp_port_scan(self, arg):
        "Nmap TCP connect scan"
        self.run_action("tcp_port_scan")

    def do_udp_port_scan(self, arg):
        "Nmap UDP scan (slow)"
        self.run_action("udp_port_scan")

    def do_aggressive_scan(self, arg):
        "Nmap aggressive (-A) full scan"
        self.run_action("aggressive_scan")

    def do_service_scan(self, arg):
        "Nmap service/version detection (-sV)"
        self.run_action("service_scan")

    def do_os_detection(self, arg):
        "Nmap OS detection (-O)"
        self.run_action("os_detection")

    def do_vuln_scan(self, arg):
        "Nmap vulnerability scripts (--script vuln)"
        self.run_action("vuln_scan")

    def do_nse_all(self, arg):
        "Nmap all safe NSE scripts"
        self.run_action("nse_all")

    def do_nse_smb(self, arg):
        "Nmap SMB-specific NSE scripts"
        self.run_action("nse_smb")

    def do_nse_http(self, arg):
        "Nmap HTTP-specific NSE scripts"
        self.run_action("nse_http")

    def do_nse_cve(self, arg):
        "Nmap script for one vulnerability: nse_cve [script], or set nse_script"
        self.run_action("nse_cve", **({"nse_script": str(arg).strip()} if str(arg).strip() else {}))

    # ── DNS / secrets ─────────────────────────────────────────────────
    def do_nslookup_dig(self, arg):
        "DNS lookup with nslookup + dig"
        self.run_action("nslookup_dig")

    def do_gitleaks(self, arg):
        "GitLeaks secret scanner"
        self.run_action("gitleaks")


def main():
    ActiveIGShell().cmdloop()
