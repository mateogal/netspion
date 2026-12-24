# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Web hacking planners (scanners, fuzzers, CMS checks, nuclei, httpx).

SQLMap keeps its own already-decoupled entry point (``WebHacking.sqlmap_auto``);
``nuclei`` receives the resolved templates directory from the caller so the
filesystem probe stays where the shell can run it.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from utils.validation import safe_filename

from services.base import (
    DNS_WORDLISTS,
    HTTPX,
    WEB_WORDLISTS,
    YES_NO,
    ParamSpec,
    PlannedCommand,
    ServiceModule,
    ToolAction,
    ToolInputError,
    choice,
    flag_header,
    flag_if,
    flag_number,
    flag_value,
    optional,
    register_module,
    required,
    verbatim,
)


_AGGRESSION = ("1", "3", "4")
# By default Katana also follows links to every other subdomain.
_SAME_HOST = ("-fs", "fqdn")
_DETECTION = ("", "passive", "mixed", "aggressive")


def _extensions(params, flag, prefix=""):
    names = [part.strip().lstrip(".") for part in optional(params, "extensions").split(",")]
    joined = ",".join(prefix + name for name in names if name)
    return [flag, joined] if joined else []


def _subfinder(params, results_dir):
    domain = required(params, "domain")
    return [PlannedCommand(["subfinder", "-d", domain, *flag_if(params, "all_sources", "-all"), "-oJ",
                            "-o", str(results_dir / f"subfinder_{safe_filename(domain)}.json")])]


def _gobuster_dns(params, results_dir):
    domain = required(params, "domain")
    wordlist = required(params, "dns_wordlist", "wordlist")
    return [PlannedCommand(["gobuster", "dns", "--domain", domain, "-w", wordlist,
                            *flag_number(params, "threads", "-t", 1, 500),
                            "-o", str(results_dir / f"gobuster_dns_{safe_filename(domain)}.txt")])]


def _gobuster_dir(params, results_dir):
    url = required(params, "url")
    wordlist = required(params, "wordlist")
    return [PlannedCommand(["gobuster", "dir", "-u", url, "-w", wordlist,
                            *flag_number(params, "threads", "-t", 1, 500), *_extensions(params, "-x"),
                            *flag_if(params, "insecure", "-k"), *flag_header(params),
                            "-o", str(results_dir / f"gobuster_url_{safe_filename(url)}.txt")])]


def _ffuf_options(params):
    return [*flag_number(params, "threads", "-t", 1, 500), *flag_number(params, "req_rate", "-rate", 1, 10000),
            *_extensions(params, "-e", "."), *flag_value(params, "match_codes", "-mc"),
            *flag_value(params, "filter_size", "-fs"), *flag_header(params)]


def _ffuf_url(params, results_dir):
    url = required(params, "url")
    if "FUZZ" not in url:  # ffuf refuses to start without its keyword
        url = url.rstrip("/") + "/FUZZ"
    wordlist = required(params, "wordlist")
    return [PlannedCommand(["ffuf", "-u", url, "-w", wordlist, "-recursion", *_ffuf_options(params),
                            "-o", str(results_dir / f"ffuf_url_{safe_filename(url)}.json")])]


def _ffuf_request(params, results_dir):
    request_file = required(params, "request_file")
    wordlist = required(params, "wordlist")
    protocol = choice(params, "request_proto", ("https", "http"), "https")
    return [PlannedCommand(["ffuf", "-request", request_file, "-request-proto", protocol, "-w", wordlist,
                            *_ffuf_options(params),
                            "-o", str(results_dir / f"ffuf_req_{safe_filename(request_file)}.json")])]


def _nuclei(params, results_dir):
    url = required(params, "url")
    templates = optional(params, "templates")
    argv = ["nuclei", "-u", url, "-o", str(results_dir / f"nuclei_{safe_filename(url)}.txt")]
    if templates:
        argv += ["-t", templates]
    argv += [*flag_value(params, "severity", "-severity"), *flag_value(params, "tags", "-tags"),
             *flag_number(params, "req_rate", "-rate-limit", 1, 10000), *flag_header(params)]
    if choice(params, "callbacks", YES_NO, "Yes") == "No":
        argv.append("-ni")
    return [PlannedCommand(argv)]


def _nuclei_tech(params, results_dir):
    url = required(params, "url")
    return [PlannedCommand(["nuclei", "-u", url, "-id", "tech-detect", *flag_header(params),
                            "-o", str(results_dir / f"nuclei_tech_{safe_filename(url)}.txt")])]


def _nuclei_cve(params, results_dir):
    """Only the templates of the chosen CVEs, not a whole scan."""
    url = required(params, "url")
    identifiers = [part.strip().upper() for part in required(params, "cve").split(",") if part.strip()]
    if not identifiers or len(identifiers) > 50 or not all(re.fullmatch(r"CVE-\d{4}-\d{4,19}", i) for i in identifiers):
        raise ToolInputError("cve must be 1 to 50 identifiers such as CVE-2021-44228, separated by commas")
    excluded = "dos" if choice(params, "intrusive", YES_NO, "No") == "Yes" else "dos,intrusive"
    argv = ["nuclei", "-u", url, "-id", ",".join(dict.fromkeys(identifiers)), "-etags", excluded,
            *flag_number(params, "req_rate", "-rate-limit", 1, 10000), *flag_header(params)]
    if choice(params, "callbacks", YES_NO, "Yes") == "No":
        argv.append("-ni")
    return [PlannedCommand([*argv, "-o", str(results_dir / f"nuclei_cve_{safe_filename(url)}.txt")])]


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
            "-content-length", *flag_if(params, "tech_detect", "-tech-detect"),
            *flag_number(params, "threads", "-threads", 1, 500),
            *flag_number(params, "req_rate", "-rate-limit", 1, 10000), *flag_header(params),
            "-o", str(results_dir / "httpx_results.txt")]
    return [PlannedCommand(argv)]


def _katana(params, results_dir):
    url = required(params, "url")
    depth = flag_number(params, "depth", "-d", 1, 20) or ["-d", "2"]
    return [PlannedCommand(["katana", "-u", url, *depth, *_SAME_HOST, *flag_if(params, "js_crawl", "-jc"),
                            *flag_number(params, "req_rate", "-rate-limit", 1, 10000), *flag_header(params),
                            "-o", str(results_dir / f"katana_{safe_filename(url)}.txt")])]


def _wpscan(params, results_dir):
    url = required(params, "url")
    argv = ["wpscan", "--url", url, "--random-user-agent", "-e", "vp,vt,tt"]
    cookies = verbatim(params, "cookies")
    if cookies:
        argv += ["--cookie-string", cookies]
    detection = choice(params, "detection", _DETECTION)
    if detection:
        argv += ["--detection-mode", detection]
    argv += [*flag_number(params, "threads", "-t", 1, 100), *flag_if(params, "insecure", "--disable-tls-checks")]
    token = verbatim(params, "api_token").strip()
    if token:
        argv += ["--api-token", token]
    # No -o: with it WPScan prints nothing, leaving the task log (and any report
    # evidence taken from it) empty.
    return [PlannedCommand(argv)]


def _commix(params, results_dir):
    url = required(params, "url")
    # Tasks have no terminal: without these, commix waits for a target list on
    # stdin and never tests the URL.
    argv = ["commix", "-u", url, "--batch", "--ignore-stdin"]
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
    return [PlannedCommand(["whatweb", "-v", url, "-a", choice(params, "aggression", _AGGRESSION, "1"), *flag_header(params),
                            "--log-verbose=" + str(results_dir / f"whatweb_{safe_filename(url)}.txt")])]


def _waf_detector(params, results_dir):
    url = required(params, "url")
    return [PlannedCommand(["wafw00f", url, "-o", str(results_dir / "wafw00f.json")])]


def _gitleaks(params, results_dir):
    repo = required(params, "git_repo")
    if not Path(repo).is_dir():
        raise ToolInputError("git_repo must be an existing git repository directory")
    return [PlannedCommand(["gitleaks", "detect", "-v", "--redact", "-s", repo, "--exit-code", "0",
                            "-r", str(results_dir / f"gitleaks_{safe_filename(repo)}.json")])]


def _jsanalyze(params, results_dir):
    url = required(params, "url")
    return [PlannedCommand(["katana", "-u", url, "-d", "1", *_SAME_HOST, "-jc", *flag_header(params),
                            "-o", str(results_dir / "katana_js.txt")])]


MODULE = ServiceModule(
    name="web",
    title="Web application attacks",
    params=(
        ParamSpec("url", "URL"),
        ParamSpec("domain", "Dominio"),
        ParamSpec("wordlist", "Lista de rutas", kind="path", candidates=WEB_WORDLISTS),
        ParamSpec("dns_wordlist", "Lista de subdominios", kind="path", candidates=DNS_WORDLISTS),
        ParamSpec("request_file", "Archivo con la petición HTTP", kind="path"),
        ParamSpec("request_proto", "Protocolo de la petición", kind="choice", choices=("https", "http"), default="https"),
        ParamSpec("urls_file", "Archivo con URL", kind="path"),
        ParamSpec("cookies", "Cookies", secret=True),
        ParamSpec("log_level", "Nivel de commix (1 a 3)"),
        ParamSpec("bodyData", "Cuerpo POST", secret=True),
        ParamSpec("git_repo", "Carpeta del repositorio Git", kind="path"),
        ParamSpec("templates", "Carpeta de plantillas de Nuclei", kind="path"),
        ParamSpec("header", "Cabecera HTTP (Authorization: Bearer …)", secret=True),
        ParamSpec("api_token", "Token de la API de WPScan", secret=True),
        ParamSpec("threads", "Hilos", kind="int"),
        ParamSpec("req_rate", "Peticiones por segundo, máximo", kind="int"),
        ParamSpec("extensions", "Extensiones (php,html,bak)"),
        ParamSpec("match_codes", "Códigos HTTP que interesan (200,301,403)"),
        ParamSpec("filter_size", "Ocultar respuestas de este tamaño"),
        ParamSpec("insecure", "Aceptar certificados no válidos", kind="choice", choices=YES_NO, default="No"),
        ParamSpec("severity", "Severidades de Nuclei (medium,high,critical)"),
        ParamSpec("tags", "Etiquetas de Nuclei (cve,misconfig)"),
        ParamSpec("cve", "CVE separados por comas (CVE-2021-44228)"),
        ParamSpec("intrusive", "Incluir pruebas que modifican algo en el objetivo", kind="choice", choices=YES_NO, default="No"),
        ParamSpec("callbacks", "Usar el servidor externo de Nuclei para detectar fallos ciegos", kind="choice",
                  choices=YES_NO, default="Yes"),
        ParamSpec("tech_detect", "Detectar tecnologías", kind="choice", choices=YES_NO, default="No"),
        ParamSpec("depth", "Profundidad de enlaces", kind="int"),
        ParamSpec("js_crawl", "Buscar rutas dentro de JavaScript", kind="choice", choices=YES_NO, default="No"),
        ParamSpec("detection", "Detección de WPScan", kind="choice", choices=_DETECTION),
        ParamSpec("aggression", "Intensidad de WhatWeb (1 discreta, 4 máxima)", kind="choice", choices=_AGGRESSION,
                  default="1"),
        ParamSpec("all_sources", "Consultar todas las fuentes (lento)", kind="choice", choices=YES_NO, default="No"),
    ),
)
_FFUF_PARAMS = ("threads", "req_rate", "extensions", "match_codes", "filter_size", "header")
for _name, _summary, _builder, _needs, _accepts, _tool in [
    ("find_subdomains_sf", "Subdomain finder (SubFinder)", _subfinder,
     ("domain",), ("all_sources",), "subfinder"),
    ("find_subdomains_gb", "Subdomain finder (GoBuster DNS)", _gobuster_dns,
     ("domain", "dns_wordlist"), ("threads",), "gobuster"),
    ("find_url_directories", "URL directory/file brute force (GoBuster dir)", _gobuster_dir,
     ("url", "wordlist"), ("threads", "extensions", "insecure", "header"), "gobuster"),
    ("fuzzing_url_params", "URL parameter fuzzing (Ffuf)", _ffuf_url,
     ("url", "wordlist"), _FFUF_PARAMS, "ffuf"),
    ("fuzzing_req_file", "Request file fuzzing (Ffuf)", _ffuf_request,
     ("request_file", "wordlist"), ("request_proto", *_FFUF_PARAMS), "ffuf"),
    ("nuclei", "Nuclei vulnerability scanner", _nuclei,
     ("url",), ("severity", "tags", "req_rate", "callbacks", "templates", "header"), "nuclei"),
    ("nuclei_tech", "Nuclei technology detection", _nuclei_tech,
     ("url",), ("header",), "nuclei"),
    ("nuclei_cve", "Nuclei check of specific CVEs", _nuclei_cve,
     ("url", "cve"), ("intrusive", "req_rate", "callbacks", "header"), "nuclei"),
    ("httpx", "httpx HTTP probe (url or urls_file)", _httpx,
     (), ("url", "urls_file", "tech_detect", "threads", "req_rate", "header"), HTTPX),
    ("katana", "Katana web crawler", _katana,
     ("url",), ("depth", "js_crawl", "req_rate", "header"), "katana"),
    ("wpscan", "WPScan WordPress scanner", _wpscan,
     ("url",), ("detection", "api_token", "threads", "insecure", "cookies"), "wpscan"),
    ("commix", "Commix command injection tester", _commix,
     ("url",), ("log_level", "cookies", "bodyData"), "commix"),
    ("whatweb", "WhatWeb technology detection", _whatweb,
     ("url",), ("aggression", "header"), "whatweb"),
    ("waf_detector", "WAF detection (wafw00f)", _waf_detector,
     ("url",), (), "wafw00f"),
    ("gitleaks", "GitLeaks secret scanner (git repo)", _gitleaks,
     ("git_repo",), (), "gitleaks"),
    ("jsanalyze", "Crawl JavaScript files from URL (katana)", _jsanalyze,
     ("url",), ("header",), "katana"),
]:
    MODULE.add(ToolAction(_name, _summary, _builder, _needs, _accepts, (_tool,)))

register_module(MODULE)
