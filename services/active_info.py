"""Active information gathering planners (Nmap, DNS, gitleaks).

Pure argv builders shared by the cmd2 CLI and the local web dashboard. The
output here is byte-for-byte equivalent to the original ``ActiveIGShell``
handlers; the only behavioural change is that the MTU for fragmented host
discovery is now an explicit parameter instead of an interactive prompt.
"""

from __future__ import annotations

import os
from functools import partial
from pathlib import Path

from utils.validation import safe_filename

from services.base import (
    ParamSpec,
    PlannedCommand,
    ServiceModule,
    ToolAction,
    choice,
    integer,
    optional,
    register_module,
    required,
)

_NMAP_BASE = ["nmap", "-v", "--reason"]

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


def _nmap_scan(params: dict, results_dir: Path, *, extra_args: list[str], prefix: str) -> list[PlannedCommand]:
    network = required(params, "network")
    safe = safe_filename(network)
    argv = list(_NMAP_BASE)
    rate = optional(params, "rate")
    if rate:
        argv += ["--min-rate", rate]
    argv += list(extra_args)
    ports = optional(params, "ports")
    if ports and ports != "top-1000":
        argv += ["-p", ports]
    argv += [network, "-oA", str(results_dir / f"{prefix}{safe}"), "--webxml"]
    return [PlannedCommand(argv)]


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
    argv = ["gitleaks", "detect", "-v", "--redact", "-s", repo,
            "-r", str(results_dir / f"gitleaks_{safe_filename(repo)}.json")]
    return [PlannedCommand(argv)]


MODULE = ServiceModule(
    name="active_info",
    title="Active Information Gathering",
    params=(
        ParamSpec("network", "Target network (192.168.1.0/24)", required=True),
        ParamSpec("domain", "Target domain"),
        ParamSpec("pkt_fragment", "Nmap fragment mode", kind="choice", choices=("Yes", "No"), default="No"),
        ParamSpec("mtu", "MTU, multiple of 8 (fragment mode only)", kind="int"),
        ParamSpec("git_repo", "Git repo path", kind="path"),
        ParamSpec("ports", "Port range or top-1000", default="top-1000"),
        ParamSpec("rate", "Nmap min rate", default="1000"),
    ),
)

MODULE.add(ToolAction("host_discover", "Nmap host discovery", _host_discover,
                      ("network",), ("pkt_fragment", "mtu"), ("nmap",)))
for _name, (_extra, _prefix, _summary) in _SCANS.items():
    MODULE.add(ToolAction(_name, _summary, partial(_nmap_scan, extra_args=_extra, prefix=_prefix),
                          ("network",), ("ports", "rate"), ("nmap",)))
MODULE.add(ToolAction("nslookup_dig", "DNS lookup with nslookup + dig", _nslookup_dig,
                      ("domain",), (), ("nslookup", "dig")))
MODULE.add(ToolAction("gitleaks", "GitLeaks secret scanner", _gitleaks, ("git_repo",), (), ("gitleaks",)))

register_module(MODULE)
