# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""OSINT reconnaissance planners (amass, assetfinder, httpx, dns*, gau, ...).

Browser shortcuts (Shodan, Censys, DeHashed) remain UI actions in the shell.
"""

from __future__ import annotations

from functools import partial
from pathlib import Path

from utils.validation import safe_filename

from services.base import (
    DNS_WORDLISTS,
    HTTPX,
    ParamSpec,
    PlannedCommand,
    ServiceModule,
    ToolAction,
    ToolInputError,
    choice,
    flag_number,
    optional,
    register_module,
    required,
)

# Shipped with dnsenum; other distributions may leave it out of the package.
_DNSENUM_LIST = "/usr/share/dnsenum/dns.txt"
_DEFAULT_DNS_WORDLIST = next((path for path in (_DNSENUM_LIST, *DNS_WORDLISTS) if Path(path).is_file()), _DNSENUM_LIST)
_DNS_TYPES = ("std", "axfr", "srv")


def _amass_argv(domain: str) -> list[str]:
    # Amass 5 stores what it finds in its own database instead of a file. Without
    # -rigid it widens the scope on its own.
    return ["amass", "enum", "-passive", "-d", domain, "-rigid"]


def _amass(params: dict, results_dir: Path) -> list[PlannedCommand]:
    return [PlannedCommand(_amass_argv(required(params, "domain")))]


def _amass_names(params: dict, results_dir: Path) -> list[PlannedCommand]:
    return [PlannedCommand(["amass", "subs", "-names", "-nocolor", "-d", required(params, "domain")])]


def _dnsenum(domain: str, wordlist: str, results_dir: Path) -> PlannedCommand:
    # Not --enum: it queries whois and reverse DNS for whole network ranges, and
    # its Google scraping aborts the run before the brute force when it fails.
    # It also writes <domain>_ips.txt to its working directory.
    return PlannedCommand(["dnsenum", "--noreverse", "--threads", "5", "--scrap", "0", "--pages", "0",
                           "-f", wordlist, domain,
                           "-o", str(results_dir / f"dnsenum_{safe_filename(domain)}.xml")], cwd=results_dir)


def _assetfinder(params: dict, results_dir: Path) -> list[PlannedCommand]:
    return [PlannedCommand(["assetfinder", "--subs-only", required(params, "domain")])]


def _httpx(params: dict, results_dir: Path) -> list[PlannedCommand]:
    urls_file = optional(params, "urls_file")
    if urls_file:
        source = Path(urls_file).expanduser()
        if not source.is_file():
            raise ToolInputError(f"Subdomains file not found: {source}")
        source_args = ["-l", str(source)]
        name = safe_filename(urls_file)
    else:
        domain = required(params, "domain", "domain (or pass a subdomains file)")
        source_args = ["-u", domain]
        name = safe_filename(domain)
    argv = [HTTPX, *source_args, "-silent", "-title", "-status-code", "-content-length",
            *flag_number(params, "threads", "-threads", 1, 500), *flag_number(params, "req_rate", "-rate-limit", 1, 10000),
            "-o", str(results_dir / f"httpx_{name}.txt")]
    return [PlannedCommand(argv)]


def _dns_enum(params: dict, results_dir: Path) -> list[PlannedCommand]:
    domain = required(params, "domain")
    wordlist = optional(params, "wordlist") or _DEFAULT_DNS_WORDLIST
    return [_dnsenum(domain, wordlist, results_dir)]


def _dns_recon(params: dict, results_dir: Path) -> list[PlannedCommand]:
    domain = required(params, "domain")
    return [PlannedCommand(["dnsrecon", "-d", domain, "-t", choice(params, "dns_type", _DNS_TYPES, "std"),
                            "--csv", str(results_dir / f"dnsrecon_{safe_filename(domain)}.csv")])]


def _single(params: dict, results_dir: Path, *, builder) -> list[PlannedCommand]:
    return [PlannedCommand(builder(required(params, "domain"), results_dir))]


_SINGLES = {
    "sublist3r": ("Sublist3r subdomain enumeration",
                  lambda d, r: ["sublist3r", "-d", d, "-o", str(r / f"sublist3r_{safe_filename(d)}.txt")]),
    "findomain": ("Findomain subdomain enumeration",
                  lambda d, r: ["findomain", "-t", d, "-u", str(r / f"findomain_{safe_filename(d)}.txt")]),
    "enum4linux": ("enum4linux SMB/CIFS enumeration",
                   lambda d, r: ["enum4linux", "-a", d]),
    "gau": ("GAU — Get All URLs from Wayback/etc",
            lambda d, r: ["getallurls", "--o", str(r / f"gau_{safe_filename(d)}.txt"), d]),
    "waybackurls": ("Wayback Machine URL extractor",
                    lambda d, r: ["waybackurls", d]),
}


def _full_recon(params: dict, results_dir: Path) -> list[PlannedCommand]:
    domain = required(params, "domain")
    safe = safe_filename(domain)
    return [
        PlannedCommand(_amass_argv(domain)),
        PlannedCommand(["assetfinder", "--subs-only", domain]),
        PlannedCommand(["sublist3r", "-d", domain, "-o", str(results_dir / f"sublist3r_{safe}.txt")]),
        _dnsenum(domain, _DEFAULT_DNS_WORDLIST, results_dir),
        PlannedCommand(["getallurls", "--o", str(results_dir / f"gau_{safe}.txt"), domain]),
    ]


MODULE = ServiceModule(
    name="osint",
    title="Advanced OSINT & Reconnaissance",
    params=(
        ParamSpec("domain", "Dominio", required=True),
        ParamSpec("urls_file", "Archivo con subdominios o URL", kind="path"),
        ParamSpec("wordlist", "Lista de subdominios", kind="path", candidates=DNS_WORDLISTS),
        ParamSpec("dns_type", "Consulta (std general, axfr transferencia de zona, srv servicios)", kind="choice",
                  choices=_DNS_TYPES, default="std"),
        ParamSpec("threads", "Hilos", kind="int"),
        ParamSpec("req_rate", "Peticiones por segundo, máximo", kind="int"),
    ),
)
MODULE.add(ToolAction("amass", "Amass subdomain enumeration (passive)", _amass, ("domain",), (), ("amass",)))
MODULE.add(ToolAction("amass_names", "Amass: list the subdomains already found", _amass_names, ("domain",), (), ("amass",)))
MODULE.add(ToolAction("assetfinder", "AssetFinder subdomain enumeration", _assetfinder, ("domain",), (), ("assetfinder",)))
MODULE.add(ToolAction("httpx", "httpx HTTP probing (domain or urls_file)", _httpx, (), ("domain", "urls_file", "threads", "req_rate"), (HTTPX,)))
MODULE.add(ToolAction("dns_enum", "dnsenum DNS enumeration", _dns_enum, ("domain",), ("wordlist",), ("dnsenum",)))
MODULE.add(ToolAction("dns_recon", "dnsrecon DNS enumeration", _dns_recon, ("domain",), ("dns_type",), ("dnsrecon",)))
for _name, (_summary, _builder) in _SINGLES.items():
    MODULE.add(ToolAction(_name, _summary, partial(_single, builder=_builder), ("domain",), (),
                          ("getallurls" if _name == "gau" else _name,)))
MODULE.add(ToolAction("full_recon", "Run amass, assetfinder, sublist3r, dnsenum and gau", _full_recon,
                      ("domain",), (), ("amass", "assetfinder", "sublist3r", "dnsenum", "getallurls")))

register_module(MODULE)
