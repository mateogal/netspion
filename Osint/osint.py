# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""OSINT module — thin cmd2 adapter over ``services.osint``.

Recon tool launches delegate to the service layer; the browser shortcuts stay
here as UI-only actions.
"""

from __future__ import annotations

import platform
import webbrowser

import cmd2
from cmd2 import with_default_category

import utils.string_format as sf
from services.osint import MODULE
from utils.base_shell import BaseShell

PLATFORM_SYSTEM = platform.system()


@with_default_category("Main commands")
class OsintShell(BaseShell):
    service_module = MODULE

    def __init__(self):
        super().__init__("OSINT", "Advanced OSINT & Reconnaissance")
        self.domain = ""
        self.wordlist = ""
        self.threads = "10"
        self.add_settable(cmd2.Settable("domain", str, "Target domain", self))
        self.add_settable(cmd2.Settable("wordlist", str, "Wordlist path", self, completer=BaseShell.path_complete))
        self.add_settable(cmd2.Settable("threads", str, "Thread count (default 10)", self))
        self.do_help("-v")

    def do_amass(self, arg):
        "Amass subdomain enumeration (passive); see results with amass_names"
        self.run_action("amass")

    def do_amass_names(self, arg):
        "List the subdomains Amass already found for the domain"
        self.run_action("amass_names")

    def do_amass_intel(self, arg):
        "Removed in Amass 5: use amass and then amass_names"
        self.perror("Amass 5 no longer has 'intel'. Use amass and then amass_names.")

    def do_assetfinder(self, arg):
        "AssetFinder subdomain enumeration"
        self.run_action("assetfinder")

    def do_httpx(self, arg):
        "httpx HTTP probing: httpx [subdomains_file], or set domain"
        self.run_action("httpx", urls_file=str(arg).strip())

    def do_dns_enum(self, arg):
        "dnsenum DNS enumeration"
        self.run_action("dns_enum")

    def do_dns_recon(self, arg):
        "dnsrecon DNS enumeration"
        self.run_action("dns_recon")

    def do_sublist3r(self, arg):
        "Sublist3r subdomain enumeration"
        self.run_action("sublist3r")

    def do_findomain(self, arg):
        "Findomain subdomain enumeration"
        self.run_action("findomain")

    def do_enum4linux(self, arg):
        "enum4linux SMB/CIFS enumeration"
        self.run_action("enum4linux")

    def do_gau(self, arg):
        "GAU — Get All URLs from Wayback/etc"
        self.run_action("gau")

    def do_waybackurls(self, arg):
        "Wayback Machine URL extractor"
        self.run_action("waybackurls")

    def do_shodan(self, arg):
        "Open Shodan.io"
        webbrowser.open("https://www.shodan.io", new=2)

    def do_censys(self, arg):
        "Open Censys.io"
        webbrowser.open("https://search.censys.io", new=2)

    def do_dehashed(self, arg):
        "Open DeHashed (breach data search)"
        webbrowser.open("https://dehashed.com", new=2)

    def do_full_recon(self, arg):
        "Run amass, assetfinder, sublist3r, dnsenum and gau for the configured domain"
        if not self.domain:
            self.perror("Required parameter is empty: domain")
            return
        print(sf.info("Starting full reconnaissance suite..."))
        self.run_action("full_recon")
        print(sf.success("Reconnaissance tasks launched. Use check_processes to monitor."))


def main():
    OsintShell().cmdloop()
