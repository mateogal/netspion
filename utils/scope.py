# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Runtime enforcement of the engagement scope.

``run_task`` calls :func:`enforce` with the final argv before any process is
created, so every front end shares one barrier. The policy fails closed: a tool
that reaches a target needs a valid, unexpired scope file, every target it was
given must be listed there, and options this module does not understand are
refused because they could introduce another target.

This prevents operator mistakes; it is not a sandbox. It cannot see what a tool
does after it starts (redirects, crawling, an interactive console).
"""

from __future__ import annotations

import ipaddress
import os
import re
import sys
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Iterable, Sequence
from urllib.parse import urlsplit

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCOPE_FILE = PROJECT_ROOT / "DOCS" / "engagement-scope.local.yaml"
_MAX_FILE = 5 * 1024 * 1024
_LABEL = re.compile(r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?")
_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
_NETWORK_KEYS = {"vpn_interface", "allowed_targets", "allowed_domains", "allowed_bssids"}


class ScopeError(ValueError):
    """A launch was refused. The message never contains argv secrets."""


# ── Scope file ───────────────────────────────────────────────────────────────


def _hostname(value: str) -> str | None:
    """Canonical hostname, or None when the text is not exactly one hostname."""
    name = value.lower().rstrip(".")
    if not name or len(name) > 253 or not all(_LABEL.fullmatch(part) for part in name.split(".")):
        return None
    return name


@dataclass(frozen=True)
class Scope:
    path: Path
    lab_id: str
    expires_at: datetime
    networks: tuple = ()
    domains: tuple[str, ...] = ()
    bssids: tuple[str, ...] = ()
    vpn_interface: str = ""

    def allows_network(self, network) -> bool:
        return any(network.version == allowed.version and network.subnet_of(allowed)
                   for allowed in self.networks)

    def allows_host(self, name: str) -> bool:
        """``lab.htb`` matches itself only; ``*.lab.htb`` matches its subdomains."""
        return any(name.endswith(entry[1:]) if entry.startswith("*.") else name == entry
                   for entry in self.domains)


def scope_file() -> Path:
    configured = os.environ.get("NETSPION_SCOPE_FILE")
    return Path(configured).expanduser() if configured else DEFAULT_SCOPE_FILE


def _strings(section: dict, key: str) -> list[str]:
    value = section.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ScopeError(f"Scope file: network.{key} must be a list of quoted strings")
    return [item.strip() for item in value]


def _expiry(value: object) -> datetime:
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            value = None
    if isinstance(value, date) and not isinstance(value, datetime):
        value = datetime(value.year, value.month, value.day)
    if not isinstance(value, datetime):
        raise ScopeError("Scope file: engagement.expires_at must be an ISO 8601 date and time")
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def load_scope(path: Path | None = None) -> Scope:
    """Read and validate the scope file. Raises ScopeError on any problem."""
    path = path or scope_file()
    if not path.is_file():
        raise ScopeError(
            f"No scope file at {path}. Copy DOCS/engagement-scope.example.yaml there and list "
            "the authorized targets, or set NETSPION_SCOPE_FILE")
    try:
        import yaml
    except ImportError:
        raise ScopeError("Reading the scope file requires PyYAML: pip install -r requirements.txt") from None
    try:
        if path.stat().st_size > _MAX_FILE:
            raise ScopeError("Scope file is too large")
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError, RecursionError, yaml.YAMLError) as exc:
        if isinstance(exc, ScopeError):
            raise
        raise ScopeError(f"Scope file could not be read ({type(exc).__name__}): {path}") from None
    return parse_scope(data, path)


def parse_scope(data: object, path: Path) -> Scope:
    """Validate already-parsed scope content; ``path`` is only for messages."""
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise ScopeError("Scope file: schema_version must be 1")
    engagement, network = data.get("engagement"), data.get("network")
    if not isinstance(engagement, dict) or not isinstance(network, dict):
        raise ScopeError("Scope file: engagement and network sections are required")
    lab_id, interface = engagement.get("lab_id"), network.get("vpn_interface")
    if any(isinstance(value, (list, dict, set)) for value in (lab_id, interface)):
        raise ScopeError("Scope file: lab_id and vpn_interface must be text")
    lab_id = str(lab_id or "").strip()
    if not lab_id or lab_id.startswith("REPLACE_WITH"):
        raise ScopeError("Scope file: set engagement.lab_id")
    unknown = sorted(str(key) for key in set(network) - _NETWORK_KEYS)
    if unknown:
        raise ScopeError("Scope file: unknown network setting(s): " + ", ".join(unknown))

    networks = []
    for item in _strings(network, "allowed_targets"):
        try:
            parsed = ipaddress.ip_network(item, strict=True)
        except ValueError:
            raise ScopeError(f"Scope file: {item!r} is not an exact IP or CIDR; "
                             "hostnames belong in allowed_domains") from None
        if parsed.prefixlen == 0:
            raise ScopeError("Scope file: allowed_targets cannot cover the whole address space")
        networks.append(parsed)
    domains = []
    for item in _strings(network, "allowed_domains"):
        wildcard = item.startswith("*.")
        name = _hostname(item[2:] if wildcard else item)
        if name is None:
            raise ScopeError(f"Scope file: invalid domain {item!r}; use host.example or *.host.example")
        domains.append("*." + name if wildcard else name)
    bssids = [item.lower() for item in _strings(network, "allowed_bssids")]
    if any(not _MAC.fullmatch(item) for item in bssids):
        raise ScopeError("Scope file: allowed_bssids must be MAC addresses")
    return Scope(path, lab_id, _expiry(engagement.get("expires_at")), tuple(networks),
                 tuple(domains), tuple(bssids), str(interface or "").strip())


def active_scope(path: Path | None = None) -> Scope:
    scope = load_scope(path)
    if datetime.now(timezone.utc) >= scope.expires_at:
        raise ScopeError(f"Scope {scope.lab_id!r} expired at {scope.expires_at.isoformat()}")
    return scope


# ── Target checks, one per way tools spell a target ──────────────────────────


def _refuse(scope: Scope, value: str) -> None:
    # Echo only text that is plainly an address or a name.
    shown = value if re.fullmatch(r"[A-Za-z0-9._:/*-]{1,100}", value) else "(unrecognized target)"
    raise ScopeError(f"{shown} is outside scope {scope.lab_id!r}")


def _host(scope: Scope, value: str, cwd: Path) -> None:
    """An IP, CIDR or hostname exactly as given. Ranges and lists are refused."""
    try:
        # strict=False: 10.10.10.10/24 makes a tool sweep the whole /24.
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        name = _hostname(value)
        if name is None or not scope.allows_host(name):
            _refuse(scope, value)
        return
    if not scope.allows_network(network):
        _refuse(scope, value)


def _url(scope: Scope, value: str, cwd: Path) -> None:
    # Several tools split comma lists, and parsers disagree about backslashes.
    for item in value.split(","):
        if not item or "\\" in item or any(ord(c) <= 32 or ord(c) == 127 for c in item):
            _refuse(scope, "")
        if "://" not in item:
            try:
                ipaddress.ip_network(item, strict=False)
            except ValueError:
                item = "//" + item
            else:
                _host(scope, item, cwd)
                continue
        try:
            host = urlsplit(item).hostname
        except ValueError:
            host = None
        _host(scope, host or "", cwd)


def _unc(scope: Scope, value: str, cwd: Path) -> None:
    _host(scope, value.replace("\\", "/").lstrip("/").split("/")[0], cwd)


def _spn(scope: Scope, value: str, cwd: Path) -> None:
    _host(scope, value.partition("/")[2], cwd)


def _identity(scope: Scope, value: str, cwd: Path) -> None:
    """user@domain"""
    _host(scope, value.rpartition("@")[2] if "@" in value else "", cwd)


def _impacket(scope: Scope, value: str, cwd: Path) -> None:
    """DOMAIN/user[:password]@host, or DOMAIN/user when the domain is contacted."""
    _host(scope, value.rpartition("@")[2] if "@" in value else value.partition("/")[0], cwd)


def _interface(scope: Scope, value: str, cwd: Path) -> None:
    if not scope.vpn_interface or value != scope.vpn_interface:
        raise ScopeError("this tool affects a whole network segment, so its interface must be "
                         "the scope's network.vpn_interface")


def _bssid(scope: Scope, value: str, cwd: Path) -> None:
    if value.lower() not in scope.bssids:
        raise ScopeError("the BSSID is not listed in network.allowed_bssids")


def _read(value: str, cwd: Path) -> str:
    try:
        path = cwd / value
        if not path.is_file() or path.stat().st_size > _MAX_FILE:
            raise OSError
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        raise ScopeError("the file with its targets is missing, unreadable or over 5 MiB") from None


def _target_file(scope: Scope, value: str, cwd: Path) -> None:
    targets = [line.strip() for line in _read(value, cwd).splitlines() if line.strip()]
    if not targets:
        raise ScopeError("the target file is empty")
    for target in targets:
        _url(scope, target, cwd)


def _request_file(scope: Scope, value: str, cwd: Path) -> None:
    """Raw HTTP request(s): check every Host header and absolute request URL."""
    text = _read(value, cwd)
    hosts = re.findall(r"(?im)^host:[ \t]*([^\r\n]*?)[ \t]*\r?$", text)
    if not hosts:
        raise ScopeError("the request file has no Host header to check")
    for target in hosts + re.findall(r"(?im)^[A-Z]+[ \t]+([a-z][a-z0-9+.-]*://\S+)", text):
        _url(scope, target, cwd)


# ── Tool policies ────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Policy:
    """How to find targets in one tool's argv."""

    targets: dict                      # option -> check for its value
    values: frozenset = frozenset()    # options whose value is not a target
    switches: frozenset = frozenset()  # options without a value ("--x=" matches a prefix)
    words: frozenset = frozenset()     # subcommands and other fixed words
    positional: object = None          # check for positional arguments
    max_positional: int | None = None  # later positionals are not targets
    lax: bool = False                  # sqlmap: accept operator options, see _sqlmap
    pattern: object = None             # further arguments that are complete and harmless


def _policy(targets=None, values="", switches="", words="", positional=None, checked=None, lax=False,
            pattern=None):
    return Policy(targets or {}, frozenset(values.split()), frozenset(switches.split()),
                  frozenset(words.split()), positional, checked, lax,
                  re.compile(pattern) if pattern else None)


def _ignored(scope: Scope, value: str, cwd: Path) -> None:
    """A positional that is not a target, such as a wordlist."""


# Operators may edit a command before launching it, so these lists cover the usual
# professional options. Left out on purpose: anything that adds or loads targets
# (-iL, -l, --resume), sends traffic through or to someone else (proxies, decoys,
# resolvers), runs programs (ffuf -input-cmd) or guesses passwords (wpscan -P).
POLICIES: dict[str, Policy] = {
    # Recon
    "nmap": _policy(values="""--min-rate --max-rate --version-intensity --script -p --top-ports --port-ratio
                        --exclude-ports --exclude --mtu --max-retries --host-timeout --script-timeout --scan-delay
                        --max-scan-delay --min-rtt-timeout --max-rtt-timeout --initial-rtt-timeout --min-parallelism
                        --max-parallelism --min-hostgroup --max-hostgroup -g --source-port --data-length --ttl
                        --stats-every -oA -oN -oX -oG""",
                    switches="""-v -vv -d --reason --open -n -R -r -F -f -6 -Pn -sn -sC -sS -sT -sU -sV -sA -sW -sM -sN
                        -sF -sX -sY -sO -PS -PA -PU -PE -PP -PM -PR -A -O --osscan-guess --osscan-limit --traceroute
                        --version-light --version-all --defeat-rst-ratelimit -p- --webxml""",
                    pattern=r"-T[0-5]|-p[TUS]?:?[0-9][0-9,:TUS-]*|-P[SAU][0-9][0-9,-]*", positional=_host),
    "nslookup": _policy(switches="-q= -type=", positional=_host),
    "dig": _policy(words="ANY A AAAA MX NS TXT SOA CNAME SRV CAA +trace +short", positional=_host),
    "whois": _policy(positional=_host),
    "theharvester": _policy({"-d": _host}, "-l -f -b"),
    "amass": _policy({"-d": _host}, "-timeout", "-passive -rigid -names -nocolor -silent -v -ip -ipv4 -ipv6 -show -summary", words="enum subs"),
    "assetfinder": _policy(switches="--subs-only", positional=_host),
    "dnsenum": _policy(values="-f --file -o --output --threads --scrap --pages -t --timeout",
                       switches="--noreverse --nocolor -r --recursion -v --verbose", positional=_host),
    "dnsrecon": _policy({"-d": _host}, "-t --type -D --dictionary --threads --lifetime -c --csv -j --json -x --xml",
                        "-a -f -k -z --tcp --iw -v"),
    "sublist3r": _policy({"-d": _host}, "-o"),
    "findomain": _policy({"-t": _host}, "-u"),
    "getallurls": _policy(values="--o", positional=_host),
    "waybackurls": _policy(positional=_host),
    "subfinder": _policy({"-d": _host}, "-o -s -sources -es -exclude-sources -rl -rate-limit -t -timeout -max-time",
                         "-oJ -all -recursive -silent -v -nc -cs -duc"),
    # Web
    # -c, -d and -r change meaning between gobuster modes, so only long names.
    "gobuster": _policy({"--domain": _host, "--do": _host, "-u": _url, "--url": _url},
                        """-w --wordlist -o --output -t --threads --timeout --to --delay -x --extensions -s --status-codes
                        -b --status-codes-blacklist --exclude-length --xl -H --headers --cookies -a --useragent -m --method
                        -U --username -P --password --retry-attempts --protocol""",
                        """-k --no-tls-validation --follow-redirect -e --expanded -q --quiet -n --no-status -f --add-slash
                        --random-agent --discover-backup --db --no-error --no-progress --no-color --force --wildcard
                        --check-cname --retry --hide-length""", words="dns dir"),
    "ffuf": _policy({"-u": _url, "-request": _request_file},
                    """-w -o -of -request-proto -H -X -b -d -t -rate -p -timeout -maxtime -maxtime-job -recursion-depth
                    -recursion-strategy -e -enc -mode -mc -ml -mmode -mr -ms -mt -mw -fc -fl -fmode -fr -fs -ft -fw -acc
                    -acs""",
                    "-recursion -ac -ach -c -v -s -r -ic -D -raw -http2 -sa -se -sf -noninteractive -ignore-body"),
    "nuclei": _policy({"-u": _url},
                      """-o -output -t -templates -id -template-id -eid -exclude-id -s -severity -es -exclude-severity -tags
                      -etags -exclude-tags -pt -type -ept -exclude-type -et -H -header -rl -rate-limit -c -concurrency
                      -timeout -retries -max-time""",
                      """-as -automatic-scan -ni -no-interactsh -nc -no-color -silent -v -verbose -stats -j -jsonl -duc
                      -disable-update-check -fr -follow-redirects"""),
    "httpx-toolkit": _policy({"-u": _url, "-l": _target_file},
                             """-o -output -t -threads -rl -rate-limit -timeout -retries -H -header -ports -mc -match-code
                             -fc -filter-code -x""",
                             """-silent -title -status-code -sc -web-server -server -content-length -cl -content-type -ct
                             -tech-detect -td -location -method -ip -cname -favicon -jarm -probe -response-time -rt
                             -line-count -lc -word-count -wc -tls-grab -follow-redirects -fr -json -j -no-color -nc -v
                             -verbose -stats -duc"""),
    # "-fs fqdn" keeps the crawl on the given host; other scopes are refused.
    "katana": _policy({"-u": _url},
                      """-d -depth -o -output -rl -rate-limit -c -concurrency -timeout -retry -ct -crawl-duration -kf
                      -known-files -H -headers -em -extension-match -ef -extension-filter -mr -match-regex -fr
                      -filter-regex -f -field -s -strategy""",
                      """-fs -field-scope -jc -js-crawl -jsl -jsluice -td -tech-detect -silent -v -verbose -nc -no-color -j
                      -jsonl -iqp -ignore-query-params -dr -disable-redirects -pc -path-climb -duc""", words="fqdn"),
    "wpscan": _policy({"--url": _url},
                      """-e --enumerate --cookie-string --api-token --http-auth --detection-mode --plugins-detection
                      --themes-detection --users-detection --plugins-version-detection -t --max-threads --throttle
                      --request-timeout --connect-timeout --user-agent --ua --format -f -o --output""",
                      """--random-user-agent --stealthy --disable-tls-checks --force --no-banner --no-update --update
                      --ignore-main-redirect -v --verbose"""),
    "commix": _policy({"-u": _url}, "--level --cookie --data", "--batch --ignore-stdin --output-dir="),
    "whatweb": _policy(values="-a --aggression -H --header -U --user-agent -c --cookie -t --max-threads --open-timeout --read-timeout",
                       switches="-v -q --quiet --no-errors --color= --log-verbose= --log-json= --log-brief=", positional=_url),
    "wafw00f": _policy(values="-o --output -f --format -T --timeout", switches="-a --findall -v -r --noredirect",
                       positional=_url),
    "lbd": _policy(positional=_host),
    "sqlmap": _policy({"-u": _url, "-r": _request_file, "-l": _request_file}, lax=True),
    # Windows networks
    "impacket-secretsdump": _policy(values="-hashes", switches="-k -no-pass", positional=_impacket),
    "impacket-psexec": _policy(switches="-k -no-pass", positional=_impacket),
    "impacket-wmiexec": _policy(values="-hashes", positional=_impacket),
    "impacket-gettgt": _policy(values="-hashes", positional=_impacket),
    "impacket-getst": _policy({"-spn": _spn}, switches="-k -no-pass", positional=_impacket),
    "impacket-ntlmrelayx": _policy({"-tf": _target_file}, switches="-smb2support -socks"),
    "responder": _policy({"-I": _interface}, switches="-Pv -A"),
    "pth-smbclient": _policy(values="-U --pw-nt-hash -W", positional=_unc),
    "pth-rpcclient": _policy(values="-U", positional=_unc),
    "smbclient": _policy({"-L": _unc}, switches="-N"),
    "crackmapexec": _policy(values="-u -p -H", words="smb winrm ssh", positional=_host),
    "bloodhound-ce-python": _policy({"-d": _host, "-dc": _host, "-ns": _host}, "-u -c -p --hashes", "--zip"),
    "certipy-ad": _policy({"-u": _identity, "-dc-ip": _host, "-domain": _host},
                       "-p -hashes -pfx -username", words="find auth"),
    "ldapdomaindump": _policy(values="-u -p -o", positional=_url),
    "adidnsdump": _policy(values="-u -p", positional=_host),
    "enum4linux": _policy(switches="-a", positional=_host),
    "enum4linux-ng": _policy(switches="-A", positional=_host),
    "kerbrute": _policy({"-d": _host, "--dc": _host}, words="userenum", positional=_ignored),
    # Online authentication
    "hydra": _policy(values="-l -L -P -o -s", positional=_host, checked=1),
    "crowbar": _policy({"-s": _host}, "-b -p -u -C -k"),
    # Wi-Fi tools that transmit to a chosen network
    "aireplay-ng": _policy({"-a": _bssid}, "-0 -c", positional=_ignored),
    "reaver": _policy({"-b": _bssid}, "-i -c -O"),
}

# These never receive a target: offline work, local listeners, passive capture
# and the lab AP, which has its own confirmation and journal.
LOCAL_TOOLS = frozenset("""
    hashcat john hashid hash-identifier gitleaks searchsploit msfvenom
    impacket-smbserver aircrack-ng airmon-ng airodump-ng wash hostapd dnsmasq lighttpd
    uname id cat ss ps ls whoami systeminfo tasklist netstat schtasks
""".split())

# Local enumeration through programs that could also run or reach something else.
_LOCAL_COMMANDS = {
    ("sudo", "-n", "-l"),
    ("find", "/", "-perm", "-4000", "-type", "f"),
    ("net", "users"),
    ("net", "localgroup", "administrators"),
}
_HELPERS = {PROJECT_ROOT / "utils" / "download.py", PROJECT_ROOT / "Wifi" / "packet_handler.py"}

# sqlmap options that name another target or load one from elsewhere. sqlmap
# accepts abbreviations, so any prefix of these is refused as well.
_SQLMAP_LONG = ("--url", "--direct", "--log-file", "--bulk-file", "--request-file", "--google-dork",
                "--config-file", "--second-url", "--second-req", "--wizard", "--shell", "--host",
                "--crawl", "--forms", "--dns-domain", "--eval", "--openapi")
_SQLMAP_SHORT = "udlmrgc"


def _tool_name(executable: str) -> str:
    name = re.split(r"[\\/]", executable)[-1].lower()
    return name[:-4] if name.endswith(".exe") else name


def _is_local(name: str, argv: Sequence[str]) -> bool:
    if name in LOCAL_TOOLS or (name, *argv[1:]) in _LOCAL_COMMANDS:
        return True
    if name == "msfconsole":
        # Handler resources and database searches; other programs are not local.
        programs = [argv[i + 1] for i, part in enumerate(argv[:-1]) if part == "-x"]
        return all(re.fullmatch(r"search cve:[0-9-]+|exit", step)
                   for program in programs for step in program.split(";"))
    if name in {"nc", "ncat", "netcat"}:
        return "-l" in argv[1:]
    if argv[0] == sys.executable:
        # Netspion's own helpers: file server, verified download, capture.
        rest = [part for part in argv[1:] if part != "-u"]
        if rest[:1] == ["-c"] or rest[:2] == ["-m", "http.server"]:
            return True
        return bool(rest) and Path(rest[0]).is_absolute() and Path(rest[0]).resolve() in _HELPERS
    return False


def _sqlmap_option(option: str) -> None:
    name = option.split("=", 1)[0]
    if name.startswith("--"):
        refused = any(target.startswith(name) for target in _SQLMAP_LONG)
    else:
        refused = option[1:2] in _SQLMAP_SHORT
    if refused:
        raise ScopeError("sqlmap options cannot add or load another target")


def _hides_target(policy: Policy, value: str) -> bool:
    """Whether the "value" of an option is really a target option.

    Some options take an optional value, and tools accept abbreviated long names.
    """
    name = value.split("=", 1)[0]
    return name in policy.targets or name.startswith("--") and len(name) > 2 and any(
        option.startswith(name) for option in policy.targets)


def _shown(option: str) -> str:
    """An option's name for a message, unless a secret could be attached to it."""
    name = option.split("=", 1)[0]
    return f"option {name}" if re.fullmatch(r"--[a-z][a-z-]*|-[A-Za-z]{1,2}", name) else "an option"


def _check_policy(policy: Policy, argv: Sequence[str], scope: Scope, cwd: Path) -> int:
    checked = positionals = 0
    index = 1
    while index < len(argv):
        part = argv[index]
        index += 1
        name, assigned, value = part.partition("=")
        if assigned and part.startswith("--") and (name in policy.targets or name in policy.values):
            if name in policy.targets:
                policy.targets[name](scope, value, cwd)
                checked += 1
        elif part in policy.targets or part in policy.values:
            if index >= len(argv):
                raise ScopeError("an option is missing its value")
            if part in policy.targets:
                policy.targets[part](scope, argv[index], cwd)
                checked += 1
            elif _hides_target(policy, argv[index]):
                raise ScopeError(f"{_shown(part)} is missing its value")
            index += 1
        elif part in policy.words or part in policy.switches or any(
                option.endswith("=") and part.startswith(option) for option in policy.switches) or (
                policy.pattern and policy.pattern.fullmatch(part)):
            continue
        elif policy.lax:
            if part.startswith("-"):
                _sqlmap_option(part)
        elif part.startswith("-"):
            raise ScopeError(f"it uses {_shown(part)}, which the scope policy does not cover")
        elif policy.positional is None:
            raise ScopeError("it has an argument the scope policy does not cover")
        else:
            positionals += 1
            if policy.max_positional is None or positionals <= policy.max_positional:
                policy.positional(scope, part, cwd)
                checked += policy.positional is not _ignored
    return checked


def _check_unknown(argv: Sequence[str], scope: Scope, cwd: Path) -> int:
    """Unknown tool: every URL and address must be in scope, and one must exist.

    Bare hostnames cannot be told apart from other words, so they do not count.
    """
    checked = 0
    for part in argv[1:]:
        url = re.search(r"[A-Za-z][A-Za-z0-9+.-]*://.*", part, re.S)
        if url:
            _url(scope, url.group(), cwd)
            checked += 1
            continue
        try:
            ipaddress.ip_network(part, strict=False)
            found = [part]
        except ValueError:
            found = re.findall(r"(?<![\w.])\d+(?:\.\d+){3}(?:/\d+)?", part)
        for address in found:
            _host(scope, address, cwd)
            checked += 1
    return checked


def enforce(argv: Sequence[str], cwd: str | os.PathLike | None = None, path: Path | None = None) -> None:
    """Raise ScopeError unless every target in argv is authorized right now.

    ``path`` selects a project's scope file instead of the global one.
    """
    name = _tool_name(argv[0])
    if _is_local(name, argv):
        return
    try:
        scope = active_scope(path)
        directory = Path(cwd or os.getcwd())
        policy = POLICIES.get(name)
        checked = (_check_policy(policy, argv, scope, directory) if policy
                   else _check_unknown(argv, scope, directory))
        if not checked:
            raise ScopeError("no target could be identified to check")
    except ScopeError as exc:
        shown = name if re.fullmatch(r"[a-z0-9._+-]{1,40}", name) else "command"
        raise ScopeError(f"Blocked {shown}: {exc}") from None


def describe(path: Path | None = None) -> Iterable[str]:
    """Human-readable status lines for the CLI."""
    try:
        scope = active_scope(path)
    except ScopeError as exc:
        return [f"Scope NOT active: {exc}.", "Tools that reach a target are blocked."]
    return [
        f"Scope {scope.lab_id} active until {scope.expires_at.isoformat()} ({scope.path})",
        "Targets: " + (", ".join(map(str, scope.networks)) or "none"),
        "Domains: " + (", ".join(scope.domains) or "none"),
        "BSSIDs: " + (", ".join(scope.bssids) or "none"),
        "VPN interface: " + (scope.vpn_interface or "none"),
    ]
