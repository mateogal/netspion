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
from services.base import ToolInputError
from utils.base_shell import BaseShell

PLATFORM_SYSTEM = platform.system()


@with_default_category("Main commands")
class OsintShell(BaseShell):
    def __init__(self):
        super().__init__("OSINT", "Advanced OSINT & Reconnaissance")
        self.domain = ""
        self.wordlist = ""
        self.threads = "10"
        self.add_settable(cmd2.Settable("domain", str, "Target domain", self))
        self.add_settable(cmd2.Settable("wordlist", str, "Wordlist path", self, completer=BaseShell.path_complete))
        self.add_settable(cmd2.Settable("threads", str, "Thread count (default 10)", self))
        self.do_help("-v")

    def _dispatch(self, action_name: str, **extra) -> None:
        params = {"domain": getattr(self, "domain", ""), "wordlist": getattr(self, "wordlist", ""), **extra}
        try:
            commands = MODULE.actions[action_name].plan(params, self.results_dir)
        except ToolInputError as exc:
            self.perror(str(exc))
            return
        for command in commands:
            self.run(command.argv, command.save_path, cwd=command.cwd)

    def do_amass(self, arg):
        "Amass subdomain enumeration (passive + active)"
        self._dispatch("amass")

    def do_amass_intel(self, arg):
        "Amass open-source intel gathering"
        self._dispatch("amass_intel")

    def do_assetfinder(self, arg):
        "AssetFinder subdomain enumeration"
        self._dispatch("assetfinder")

    def do_httpx(self, arg):
        "httpx HTTP probing: httpx [subdomains_file], or set domain"
        self._dispatch("httpx", urls_file=str(arg).strip())

    def do_dns_enum(self, arg):
        "dnsenum DNS enumeration"
        self._dispatch("dns_enum")

    def do_dns_recon(self, arg):
        "dnsrecon DNS enumeration"
        self._dispatch("dns_recon")

    def do_sublist3r(self, arg):
        "Sublist3r subdomain enumeration"
        self._dispatch("sublist3r")

    def do_findomain(self, arg):
        "Findomain subdomain enumeration"
        self._dispatch("findomain")

    def do_enum4linux(self, arg):
        "enum4linux SMB/CIFS enumeration"
        self._dispatch("enum4linux")

    def do_gau(self, arg):
        "GAU — Get All URLs from Wayback/etc"
        self._dispatch("gau")

    def do_waybackurls(self, arg):
        "Wayback Machine URL extractor"
        self._dispatch("waybackurls")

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
        self._dispatch("full_recon")
        print(sf.success("Reconnaissance tasks launched. Use check_processes to monitor."))


def main():
    OsintShell().cmdloop()
