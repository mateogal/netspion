# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Passive Information Gathering — thin cmd2 adapter over ``services.passive_info``.

whois and theHarvester delegate to the service layer; the browser shortcuts
remain UI-only actions of the shell.
"""

from __future__ import annotations

import platform
import webbrowser

import cmd2
from cmd2 import with_default_category

from services.passive_info import MODULE
from utils.base_shell import BaseShell

PLATFORM_SYSTEM = platform.system()


@with_default_category("Main commands")
class PassiveIGShell(BaseShell):
    service_module = MODULE

    def __init__(self):
        super().__init__("Passive-IG", "Passive Information Gathering")
        self.domain = ""
        self.limit = "500"
        self.add_settable(cmd2.Settable("domain", str, "Target Domain", self))
        self.add_settable(cmd2.Settable("limit", str, "theHarvester result limit", self))
        self.do_help("-v")

    def do_whois(self, arg):
        "WHOIS lookup"
        self.run_action("whois")

    def do_theharvester(self, arg):
        "theHarvester OSINT"
        self.run_action("theharvester")

    def do_shodan(self, arg):
        "Open Shodan"
        webbrowser.open("https://www.shodan.io", new=2)

    def do_censys(self, arg):
        "Open Censys"
        webbrowser.open("https://search.censys.io", new=2)

    def do_google_db(self, arg):
        "Open Google Hacking Database"
        webbrowser.open("https://www.exploit-db.com/google-hacking-database", new=2)

    def do_archiveorg(self, arg):
        "Open Archive.org"
        webbrowser.open("https://archive.org", new=2)

    def do_dnsdumpster(self, arg):
        "Open DNSDumpster"
        webbrowser.open("https://dnsdumpster.com/", new=2)

    def do_internalallthings(self, arg):
        "Open InternalAllTheThings"
        webbrowser.open("https://swisskyrepo.github.io/InternalAllTheThings/", new=2)

    def do_hackerone(self, arg):
        "Open HackerOne Hacktivity"
        webbrowser.open("https://hackerone.com/hacktivity", new=2)

    def do_exploitdb(self, arg):
        "Open Exploit-DB"
        webbrowser.open("https://www.exploit-db.com", new=2)


def main():
    PassiveIGShell().cmdloop()
