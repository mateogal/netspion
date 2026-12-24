# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Active information gathering planners (Nmap, DNS, gitleaks).

Pure argv builders shared by the cmd2 CLI and the local web dashboard. The
output here is byte-for-byte equivalent to the original ``ActiveIGShell``
handlers; the only behavioural change is that the MTU for fragmented host
discovery is now an explicit parameter instead of an interactive prompt.
"""

from __future__ import annotations

import os
import re
from functools import partial
from pathlib import Path

from utils.validation import safe_filename

from services.base import (
    YES_NO,
    ParamSpec,
    PlannedCommand,
    ServiceModule,
    ToolAction,
    ToolInputError,
    choice,
    flag_if,
    flag_number,
    integer,
    optional,
    register_module,
    required,
)

# Without a terminal Nmap only reports progress when asked to.
_NMAP_BASE = ["nmap", "-v", "--reason", "--stats-every", "10s"]
_SPEEDS = ("", "1", "2", "3", "4", "5")

# Wildcards and categories also select scripts that crash services, guess
# passwords or broadcast to hosts nobody authorized; those are left out.
# action name -> (extra nmap args, output prefix, help summary)
_SCANS = {
    "syn_port_scan": (["-sS"], "portScanSYN_", "Nmap SYN scan (stealth + fast)"),
    "tcp_port_scan": (["-sT"], "portScanTCP_", "Nmap TCP connect scan"),
    "udp_port_scan": (["-sU"], "portScanUDP_", "Nmap UDP scan (slow)"),
    "aggressive_scan": (["-A"], "portScanAll_", "Nmap aggressive (-A) full scan"),
    "service_scan": (["-sV", "--version-intensity", "9"], "serviceScan_", "Nmap service/version detection (-sV)"),
    "os_detection": (["-O", "--osscan-guess"], "osDetect_", "Nmap OS detection (-O)"),
    "vuln_scan": (["-sV", "--script", "vuln and not dos"], "vulnScan_",
                  "Nmap vulnerability scripts (vuln, without DoS)"),
    "nse_all": (["-sV", "--script", "safe and not broadcast"], "nseSafe_",
                "Nmap safe NSE scripts (without broadcast)"),
    "nse_smb": (["-sV", "--script", "smb-enum*"], "nseSMB_", "Nmap SMB-specific NSE scripts"),
    "nse_http": (["-sV", "--script", "http-* and not (dos or brute)"], "nseHTTP_",
                 "Nmap HTTP NSE scripts (without DoS or brute force)"),
}


def _ports(params: dict) -> list[str]:
    """``top-N``, ``all`` or an Nmap port list; Nmap's own default is top-1000."""
    ports = optional(params, "ports")
    if not ports or ports == "top-1000":
        return []
    if ports == "all":
        return ["-p-"]
    if ports.startswith("top-"):
        return ["--top-ports", str(integer({"ports": ports[4:]}, "ports", 1, 65535, "ports (top-N)"))]
    return ["-p", ports]


def _nmap_scan(params: dict, results_dir: Path, *, extra_args: list[str], prefix: str) -> list[PlannedCommand]:
    network = required(params, "network")
    safe = safe_filename(network)
    argv = list(_NMAP_BASE)
    rate = optional(params, "rate")
    if rate:
        argv += ["--min-rate", rate]
    argv += list(extra_args)
    argv += _ports(params)
    speed = choice(params, "speed", _SPEEDS)
    if speed:
        argv.append(f"-T{speed}")
    argv += flag_number(params, "max_retries", "--max-retries", 0, 10)
    argv += flag_if(params, "skip_ping", "-Pn")
    argv += [network, "-oA", str(results_dir / f"{prefix}{safe}"), "--webxml"]
    return [PlannedCommand(argv)]


def _nse_cve(params: dict, results_dir: Path) -> list[PlannedCommand]:
    """One installed script that checks a published vulnerability."""
    script = required(params, "nse_script")
    # A plain name: no paths, wildcards, categories or lists of scripts.
    if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)+", script):
        raise ToolInputError("nse_script must be the name of one Nmap script")
    return _nmap_scan(params, results_dir, extra_args=["-sV", "--script", script], prefix=f"{script}_")


def _host_discover(params: dict, results_dir: Path) -> list[PlannedCommand]:
    network = required(params, "network")
    safe = safe_filename(network)
    if choice(params, "pkt_fragment", ("Yes", "No"), "No") == "No":
        argv = [*_NMAP_BASE, "-sn", "-PS", network,
                "-oA", str(results_dir / f"hostDiscovery_{safe}"), "--webxml"]
    else:
        mtu = integer(params, "mtu", 8, 65528, "MTU", multiple_of=8)
        argv = [*_NMAP_BASE, "-sS", "-p-", "--mtu", str(mtu), network,
                "-oA", str(results_dir / f"mtu_hostDiscovery_{safe}"), "--webxml"]
    return [PlannedCommand(argv)]


def _nslookup_dig(params: dict, results_dir: Path) -> list[PlannedCommand]:
    domain = required(params, "domain")
    log_dir = str(results_dir / safe_filename(domain)) + os.sep
    return [
        PlannedCommand(["nslookup", "-q=any", domain], save_path=log_dir),
        PlannedCommand(["dig", domain, "ANY", "+trace"], save_path=log_dir),
    ]


def _gitleaks(params: dict, results_dir: Path) -> list[PlannedCommand]:
    repo = required(params, "git_repo")
    # Finding secrets is a result, not a failed task.
    argv = ["gitleaks", "detect", "-v", "--redact", "-s", repo, "--exit-code", "0",
            "-r", str(results_dir / f"gitleaks_{safe_filename(repo)}.json")]
    return [PlannedCommand(argv)]


MODULE = ServiceModule(
    name="active_info",
    title="Active Information Gathering",
    params=(
        ParamSpec("network", "IP o red (192.0.2.0/28)", required=True),
        ParamSpec("domain", "Dominio"),
        ParamSpec("pkt_fragment", "Fragmentar paquetes", kind="choice", choices=("Yes", "No"), default="No"),
        ParamSpec("mtu", "MTU, múltiplo de 8 (solo al fragmentar)", kind="int"),
        ParamSpec("git_repo", "Carpeta del repositorio Git", kind="path"),
        ParamSpec("ports", "Puertos (80,443 · 1-1024 · top-100 · all)", default="top-1000"),
        ParamSpec("nse_script", "Script de Nmap (http-vuln-cve2017-5638)"),
        ParamSpec("rate", "Paquetes por segundo, mínimo", default="1000"),
        ParamSpec("speed", "Velocidad de Nmap (1 lento, 5 agresivo)", kind="choice", choices=_SPEEDS),
        ParamSpec("max_retries", "Reintentos por puerto", kind="int"),
        ParamSpec("skip_ping", "Tratar los equipos como activos (-Pn)", kind="choice", choices=YES_NO, default="No"),
    ),
)

MODULE.add(ToolAction("host_discover", "Nmap host discovery", _host_discover,
                      ("network",), ("pkt_fragment", "mtu"), ("nmap",)))
for _name, (_extra, _prefix, _summary) in _SCANS.items():
    MODULE.add(ToolAction(_name, _summary, partial(_nmap_scan, extra_args=_extra, prefix=_prefix),
                          ("network",), ("ports", "rate", "speed", "max_retries", "skip_ping"), ("nmap",)))
MODULE.add(ToolAction("nse_cve", "Nmap check of one vulnerability", _nse_cve,
                      ("network", "nse_script"), ("ports", "rate", "speed", "max_retries", "skip_ping"), ("nmap",)))
MODULE.add(ToolAction("nslookup_dig", "DNS lookup with nslookup + dig", _nslookup_dig,
                      ("domain",), (), ("nslookup", "dig")))
MODULE.add(ToolAction("gitleaks", "GitLeaks secret scanner", _gitleaks, ("git_repo",), (), ("gitleaks",)))

register_module(MODULE)
