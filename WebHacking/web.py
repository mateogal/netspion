"""Web Hacking module — thin cmd2 adapter over ``services.web``.

Tool launches delegate to the service layer. SQLMap keeps its own decoupled
entry point; the nuclei templates directory is probed here (so the shell owns
the filesystem check) and passed to the planner.
"""

from __future__ import annotations

import platform
import shlex
from pathlib import Path

import cmd2
from cmd2 import with_default_category

import utils.string_format as sf
from services.web import MODULE
from services.base import ToolInputError
from utils.base_shell import BaseShell

PLATFORM_SYSTEM = platform.system()

_PARAM_NAMES = ("url", "domain", "wordlist", "request_file", "cookies", "log_level", "bodyData")


@with_default_category("Main commands")
class WebHacking(BaseShell):
    def __init__(self):
        super().__init__("WebHacking", "Web application attacks")
        self.url = ""
        self.domain = ""
        self.wordlist = ""
        self.cookies = ""
        self.request_file = ""
        self.log_level = ""
        self.bodyData = ""
        self.threads = "50"
        self.add_settable(cmd2.Settable("url", str, "Target URL", self))
        self.add_settable(cmd2.Settable("wordlist", str, "Wordlist file path", self, completer=cmd2.Cmd.path_complete))
        self.add_settable(cmd2.Settable("domain", str, "Target domain", self))
        self.add_settable(cmd2.Settable("request_file", str, "Request file path", self, completer=cmd2.Cmd.path_complete))
        self.add_settable(cmd2.Settable("log_level", str, "Log level", self))
        self.add_settable(cmd2.Settable("bodyData", str, "POST body data", self))
        self.add_settable(cmd2.Settable("cookies", str, "Cookies", self))
        self.add_settable(cmd2.Settable("threads", str, "Thread count", self))
        self.do_help("-v")

    def _dispatch(self, action_name: str, **extra) -> None:
        params = {name: getattr(self, name, "") for name in _PARAM_NAMES}
        params.update(extra)
        try:
            commands = MODULE.actions[action_name].plan(params, self.results_dir)
        except ToolInputError as exc:
            self.perror(str(exc))
            return
        for command in commands:
            self.run(command.argv, command.save_path, cwd=command.cwd)

    # ── Subdomain discovery ───────────────────────────────────────────
    def do_find_subdomains_sf(self, arg):
        "Subdomain finder (SubFinder)"
        self._dispatch("find_subdomains_sf")

    def do_find_subdomains_gb(self, arg):
        "Subdomain finder (GoBuster DNS)"
        self._dispatch("find_subdomains_gb")

    def do_find_url_directories(self, arg):
        "URL directory/file brute force (GoBuster dir)"
        self._dispatch("find_url_directories")

    def do_fuzzing_url_params(self, arg):
        "URL parameter fuzzing (Ffuf)"
        self._dispatch("fuzzing_url_params")

    def do_fuzzing_req_file(self, arg):
        "Request file fuzzing (Ffuf)"
        self._dispatch("fuzzing_req_file")

    # ── Vuln scanners ─────────────────────────────────────────────────
    def do_nuclei(self, arg):
        "Nuclei vulnerability scanner"
        templates = Path("~/nuclei-templates").expanduser()
        self._dispatch("nuclei", templates=str(templates) if templates.is_dir() else "")

    def do_nuclei_tech(self, arg):
        "Nuclei technology detection"
        self._dispatch("nuclei_tech")

    def do_httpx(self, arg):
        "httpx HTTP probe: httpx [urls_file], or set url"
        self._dispatch("httpx", urls_file=str(arg).strip())

    def do_katana(self, arg):
        "Katana web crawler"
        self._dispatch("katana")

    def do_wpscan(self, arg):
        "WPScan WordPress vulnerability scanner"
        self._dispatch("wpscan")

    def do_commix(self, arg):
        "Commix command injection tester"
        self._dispatch("commix")

    # ── CMS / tech detection ──────────────────────────────────────────
    def do_whatweb(self, arg):
        "WhatWeb technology detection"
        self._dispatch("whatweb")

    def do_waf_detector(self, arg):
        "WAF detection (wafw00f)"
        self._dispatch("waf_detector")

    # ── JS / secrets ──────────────────────────────────────────────────
    def do_gitleaks(self, arg):
        "GitLeaks secret scanner (git repo)"
        git_repo = str(arg).strip() or self.request_file
        if not git_repo:
            print("Usage: gitleaks <git_repo_path> or set request_file")
            return
        self._dispatch("gitleaks", git_repo=git_repo)

    def do_sqlmap(self, arg):
        "SQLMap [extra options] using url, or request_file for a raw HTTP request"
        from WebHacking.sqlmap_auto import run_check

        try:
            options = shlex.split(str(arg))
        except ValueError:
            print(sf.fail("SQLMap options contain unbalanced quotes"))
            return
        run_check("u" if self.url else "r", self.url, self.request_file, options,
                  save_path=self.resultsPath, runner=self.run)

    def do_jsanalyze(self, arg):
        "Analyze JavaScript files from URL"
        if not self.url:
            self.perror("Required parameter is empty: url")
            return
        self._dispatch("jsanalyze")
        print("Use: cat katana_js.txt | grep '\\.js$' | while read u; do curl -s \"$u\" | grep -i 'api\\|token\\|secret\\|key'; done")


def main():
    WebHacking().cmdloop()
