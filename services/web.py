"""Web hacking planners (scanners, fuzzers, CMS checks, nuclei, httpx).

SQLMap keeps its own already-decoupled entry point (``WebHacking.sqlmap_auto``);
``nuclei`` receives the resolved templates directory from the caller so the
filesystem probe stays where the shell can run it.
"""

from __future__ import annotations

import os
from pathlib import Path

from utils.validation import safe_filename

from services.base import (
    HTTPX,
    ParamSpec,
    PlannedCommand,
    ServiceModule,
    ToolAction,
    ToolInputError,
    choice,
    optional,
    register_module,
    required,
    verbatim,
)


def _subfinder(params, results_dir):
    domain = required(params, "domain")
    return [PlannedCommand(["subfinder", "-d", domain, "-oJ",
                            "-o", str(results_dir / f"subfinder_{safe_filename(domain)}.json")])]


def _gobuster_dns(params, results_dir):
    domain = required(params, "domain")
    wordlist = required(params, "wordlist")
    return [PlannedCommand(["gobuster", "dns", "--domain", domain, "-w", wordlist,
                            "-o", str(results_dir / f"gobuster_dns_{safe_filename(domain)}.txt")])]


def _gobuster_dir(params, results_dir):
    url = required(params, "url")
    wordlist = required(params, "wordlist")
    return [PlannedCommand(["gobuster", "dir", "-u", url, "-w", wordlist,
                            "-o", str(results_dir / f"gobuster_url_{safe_filename(url)}.txt")])]


def _ffuf_url(params, results_dir):
    url = required(params, "url")
    wordlist = required(params, "wordlist")
    return [PlannedCommand(["ffuf", "-u", url, "-w", wordlist, "-recursion",
                            "-o", str(results_dir / f"ffuf_url_{safe_filename(url)}.json")])]


def _ffuf_request(params, results_dir):
    request_file = required(params, "request_file")
    wordlist = required(params, "wordlist")
    protocol = choice(params, "request_proto", ("https", "http"), "https")
    return [PlannedCommand(["ffuf", "-request", request_file, "-request-proto", protocol, "-w", wordlist,
                            "-o", str(results_dir / f"ffuf_req_{safe_filename(request_file)}.json")])]


def _nuclei(params, results_dir):
    url = required(params, "url")
    templates = optional(params, "templates")
    argv = ["nuclei", "-u", url, "-o", str(results_dir / f"nuclei_{safe_filename(url)}.txt")]
    if templates:
        argv += ["-t", templates]
    return [PlannedCommand(argv)]


def _nuclei_tech(params, results_dir):
    url = required(params, "url")
    return [PlannedCommand(["nuclei", "-u", url, "-id", "tech-detect",
                            "-o", str(results_dir / f"nuclei_tech_{safe_filename(url)}.txt")])]


def _httpx(params, results_dir):
    urls_file = optional(params, "urls_file")
    if urls_file:
        source = Path(urls_file).expanduser()
        if not source.is_file():
            raise ToolInputError(f"URLs file not found: {source}")
        source_args = ["-l", str(source)]
    else:
        source_args = ["-u", required(params, "url", "url (or pass a urls file)")]
    argv = [HTTPX, *source_args, "-silent", "-title", "-status-code", "-web-server",
            "-content-length", "-o", str(results_dir / "httpx_results.txt")]
    return [PlannedCommand(argv)]


def _katana(params, results_dir):
    url = required(params, "url")
    return [PlannedCommand(["katana", "-u", url, "-d", "2",
                            "-o", str(results_dir / f"katana_{safe_filename(url)}.txt")])]


def _wpscan(params, results_dir):
    url = required(params, "url")
    argv = ["wpscan", "--url", url, "--random-user-agent", "-e", "vp,vt,tt"]
    cookies = verbatim(params, "cookies")
    if cookies:
        argv += ["--cookie-string", cookies]
    # No -o: with it WPScan prints nothing, leaving the task log (and any report
    # evidence taken from it) empty.
    return [PlannedCommand(argv)]


def _commix(params, results_dir):
    url = required(params, "url")
    argv = ["commix", "-u", url]
    log_level = optional(params, "log_level")
    if log_level:
        argv += ["--level", log_level]
    cookies = verbatim(params, "cookies")
    if cookies:
        argv += ["--cookie", cookies]
    body = verbatim(params, "bodyData")
    if body:
        argv += ["--data", body]
    argv.append("--output-dir=" + str(results_dir) + os.sep)
    return [PlannedCommand(argv)]


def _whatweb(params, results_dir):
    url = required(params, "url")
    return [PlannedCommand(["whatweb", "-v", url,
                            "--log-verbose=" + str(results_dir / f"whatweb_{safe_filename(url)}.txt")])]


def _waf_detector(params, results_dir):
    url = required(params, "url")
    return [PlannedCommand(["wafw00f", url, "-o", str(results_dir / "wafw00f.json")])]


def _gitleaks(params, results_dir):
    repo = required(params, "git_repo")
    if not Path(repo).is_dir():
        raise ToolInputError("git_repo must be an existing git repository directory")
    return [PlannedCommand(["gitleaks", "detect", "-v", "--redact", "-s", repo,
                            "-r", str(results_dir / f"gitleaks_{safe_filename(repo)}.json")])]


def _jsanalyze(params, results_dir):
    url = required(params, "url")
    return [PlannedCommand(["katana", "-u", url, "-d", "1",
                            "-o", str(results_dir / "katana_js.txt")])]


MODULE = ServiceModule(
    name="web",
    title="Web application attacks",
    params=(
        ParamSpec("url", "Target URL"),
        ParamSpec("domain", "Target domain"),
        ParamSpec("wordlist", "Wordlist file path", kind="path"),
        ParamSpec("request_file", "Request file path", kind="path"),
        ParamSpec("request_proto", "Request file protocol", kind="choice", choices=("https", "http"), default="https"),
        ParamSpec("urls_file", "URLs file for httpx", kind="path"),
        ParamSpec("cookies", "Cookies", secret=True),
        ParamSpec("log_level", "commix level"),
        ParamSpec("bodyData", "POST body data", secret=True),
        ParamSpec("git_repo", "Git repo path", kind="path"),
        ParamSpec("templates", "Resolved nuclei templates dir (optional)"),
    ),
)
for _name, _summary, _builder, _needs, _accepts, _tool in [
    ("find_subdomains_sf", "Subdomain finder (SubFinder)", _subfinder,
     ("domain",), (), "subfinder"),
    ("find_subdomains_gb", "Subdomain finder (GoBuster DNS)", _gobuster_dns,
     ("domain", "wordlist"), (), "gobuster"),
    ("find_url_directories", "URL directory/file brute force (GoBuster dir)", _gobuster_dir,
     ("url", "wordlist"), (), "gobuster"),
    ("fuzzing_url_params", "URL parameter fuzzing (Ffuf)", _ffuf_url,
     ("url", "wordlist"), (), "ffuf"),
    ("fuzzing_req_file", "Request file fuzzing (Ffuf)", _ffuf_request,
     ("request_file", "wordlist"), ("request_proto",), "ffuf"),
    ("nuclei", "Nuclei vulnerability scanner", _nuclei,
     ("url",), ("templates",), "nuclei"),
    ("nuclei_tech", "Nuclei technology detection", _nuclei_tech,
     ("url",), (), "nuclei"),
    ("httpx", "httpx HTTP probe (url or urls_file)", _httpx,
     (), ("url", "urls_file"), HTTPX),
    ("katana", "Katana web crawler", _katana,
     ("url",), (), "katana"),
    ("wpscan", "WPScan WordPress scanner", _wpscan,
     ("url",), ("cookies",), "wpscan"),
    ("commix", "Commix command injection tester", _commix,
     ("url",), ("log_level", "cookies", "bodyData"), "commix"),
    ("whatweb", "WhatWeb technology detection", _whatweb,
     ("url",), (), "whatweb"),
    ("waf_detector", "WAF detection (wafw00f)", _waf_detector,
     ("url",), (), "wafw00f"),
    ("gitleaks", "GitLeaks secret scanner (git repo)", _gitleaks,
     ("git_repo",), (), "gitleaks"),
    ("jsanalyze", "Crawl JavaScript files from URL (katana)", _jsanalyze,
     ("url",), (), "katana"),
]:
    MODULE.add(ToolAction(_name, _summary, _builder, _needs, _accepts, (_tool,)))

register_module(MODULE)
