# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Native installation of the tools that a distribution other than Kali does not package.

Used by install.sh. Everything goes to one folder of the user and nothing needs
root. Sources are the official ones of each project: its GitHub release, checked
against its published SHA-256, its repository, PyPI, RubyGems or CPAN.

    python3 install_tools.py --root FOLDER [--update] TOOL...
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import urllib.request
import venv
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

MACHINE = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine().lower(), "")
_MAX_DOWNLOAD = 200 * 1024 * 1024
_MAX_PROGRAM = 500 * 1024 * 1024

# command: repository, archive, published checksums, program inside the archive.
RELEASES = {
    "subfinder": ("projectdiscovery/subfinder", "subfinder_{v}_linux_{m}.zip", "subfinder_{v}_checksums.txt", "subfinder"),
    "httpx-toolkit": ("projectdiscovery/httpx", "httpx_{v}_linux_{m}.zip", "httpx_{v}_checksums.txt", "httpx"),
    "katana": ("projectdiscovery/katana", "katana_{v}_linux_{m}.zip", "katana-{v}-checksums.txt", "katana"),
    "nuclei": ("projectdiscovery/nuclei", "nuclei_{v}_linux_{m}.zip", "nuclei_{v}_checksums.txt", "nuclei"),
    "getallurls": ("lc/gau", "gau_{v}_linux_{m}.tar.gz", "gau_{v}_checksums.txt", "gau"),
    "ffuf": ("ffuf/ffuf", "ffuf_{v}_linux_{m}.tar.gz", "ffuf_{v}_checksums.txt", "ffuf"),
    "gobuster": ("OJ/gobuster", "gobuster_Linux_{x86}.tar.gz", "gobuster_{v}_checksums.txt", "gobuster"),
    "gitleaks": ("gitleaks/gitleaks", "gitleaks_{v}_linux_{x64}.tar.gz", "gitleaks_{v}_checksums.txt", "gitleaks"),
    "amass": ("owasp-amass/amass", "amass_linux_{m}.tar.gz", "amass_checksums.txt", "amass"),
}

# These projects publish no checksums, so the version and its sum are fixed here.
PINNED = {
    ("findomain", "amd64"): ("https://github.com/Findomain/Findomain/releases/download/11.0.0/findomain-linux.zip",
                             "67763aef09f74a7cc83e088203ccecb2112d0545535dd753bdee0fe406e765b7"),
    ("findomain", "arm64"): ("https://github.com/Findomain/Findomain/releases/download/11.0.0/findomain-aarch64.zip",
                             "c42f6287e03fc6a1646871cbc40b08349d43a214881da8d176a30fcbabd9a2f6"),
    ("assetfinder", "amd64"): ("https://github.com/tomnomnom/assetfinder/releases/download/v0.1.1/assetfinder-linux-amd64-0.1.1.tgz",
                               "a7c61fe7b8ac16b35b94c1967dfabe0a536efd04283a3764226b30ff75472b20"),
}

# command: version of Python, what to install, {command: program of its environment}.
# impacket has too many programs to list: all of them are linked, as Kali does.
PYTHON = {
    "theHarvester": ("3.14", ["git+https://github.com/laramies/theHarvester"], {"theHarvester": "theHarvester"}),
    "dnsrecon": ("3.14", ["git+https://github.com/darkoperator/dnsrecon"], {"dnsrecon": "dnsrecon"}),
    "wafw00f": ("3.13", ["wafw00f"], {"wafw00f": "wafw00f"}),
    "sublist3r": ("3.12", ["git+https://github.com/aboul3la/Sublist3r"], {"sublist3r": "sublist3r"}),
    "sqlmap": ("3.13", ["sqlmap"], {"sqlmap": "sqlmap"}),
    "impacket-secretsdump": ("3.13", ["impacket"], {}),
    # CrackMapExec is no longer maintained; NetExec is its continuation and takes the same arguments.
    "netexec": ("3.13", ["git+https://github.com/Pennyw0rth/NetExec"], {"netexec": "netexec", "nxc": "nxc", "crackmapexec": "netexec"}),
    "certipy-ad": ("3.13", ["certipy-ad"], {"certipy-ad": "certipy"}),
    "bloodhound-ce-python": ("3.13", ["bloodhound-ce"], {"bloodhound-ce-python": "bloodhound-ce-python"}),
    "enum4linux-ng": ("3.13", ["git+https://github.com/cddmp/enum4linux-ng"], {"enum4linux-ng": "enum4linux-ng"}),
    "ldapdomaindump": ("3.13", ["ldapdomaindump"], {"ldapdomaindump": "ldapdomaindump"}),
    "crowbar": ("3.13", ["git+https://github.com/galkan/crowbar"], {"crowbar": "crowbar"}),
    "hashid": ("3.12", ["hashid"], {"hashid": "hashid"}),
}

# command: repository, program inside it, interpreter, Python requirements.
SCRIPTS = {
    "commix": ("https://github.com/commixproject/commix.git", "commix.py", "python3", None),
    "hash-identifier": ("https://github.com/blackploit/hash-identifier.git", "hash-id.py", "python3", None),
    "responder": ("https://github.com/lgandx/Responder.git", "Responder.py", "python", "requirements.txt"),
    "enum4linux": ("https://github.com/CiscoCXSecurity/enum4linux.git", "enum4linux.pl", "perl", None),
    "lbd": ("https://gitlab.com/kalilinux/packages/lbd.git", "lbd", "bash", None),
    "dnsenum": ("https://github.com/SparrowOchon/dnsenum2.git", "dnsenum.pl", "perl", None),
    "whatweb": ("https://github.com/urbanadventurer/WhatWeb.git", "whatweb", "ruby", None),
    "searchsploit": ("https://gitlab.com/exploit-database/exploitdb.git", "searchsploit", "bash", None),
}
OTHERS = ("wpscan", "seclists")
NAMES = (*RELEASES, "findomain", "assetfinder", *PYTHON, *SCRIPTS, *OTHERS)


class ToolError(RuntimeError):
    """A tool could not be installed; the message is safe to show."""


def _get(url: str, limit: int = _MAX_DOWNLOAD) -> tuple[bytes, str]:
    request = urllib.request.Request(url, headers={"User-Agent": "Netspion"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            content, final = response.read(limit + 1), response.geturl()
    except (OSError, ValueError) as exc:
        raise ToolError(f"no se pudo descargar {url} ({type(exc).__name__})") from None
    if len(content) > limit or not final.startswith("https://"):
        raise ToolError(f"descarga no válida: {url}")
    return content, final


def _program(archive: bytes, name: str) -> bytes:
    """The one regular file called ``name`` in a zip or tar archive."""
    if archive[:2] == b"PK":
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            for item in bundle.infolist():
                if Path(item.filename).name == name and not item.is_dir() and item.file_size <= _MAX_PROGRAM:
                    return bundle.read(item)
    else:
        with tarfile.open(fileobj=io.BytesIO(archive)) as bundle:
            for item in bundle:
                if Path(item.name).name == name and item.isfile() and item.size <= _MAX_PROGRAM:
                    return bundle.extractfile(item).read()
    raise ToolError(f"el archivo publicado no contiene {name}")


def _expected(checksums: str, archive: str) -> str:
    for line in checksums.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == archive and re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            return parts[0].lower()
    raise ToolError(f"no hay una suma publicada para {archive}")


class Installer:
    def __init__(self, root: Path):
        self.root, self.bin = root, root / "bin"
        self.bin.mkdir(parents=True, exist_ok=True)

    # ── Small pieces ─────────────────────────────────────────────────────────

    def run(self, *argv: object, timeout: int = 1800, **environment: str) -> None:
        clean = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME", "VIRTUAL_ENV", "RUBYOPT", "PERL5LIB")}
        try:
            result = subprocess.run([str(part) for part in argv], env=clean | {"GIT_TERMINAL_PROMPT": "0", **environment}, timeout=timeout,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ToolError(f"{argv[0]}: {type(exc).__name__}") from None
        if result.returncode:
            raise ToolError(" / ".join(line.strip() for line in result.stdout.strip().splitlines()[-4:])[-500:] or f"{argv[0]} falló")

    def write(self, name: str, content: bytes) -> None:
        """Replace a command at once, even while the old one is running."""
        fresh = self.bin / f".{name}.nuevo"
        fresh.write_bytes(content)
        fresh.chmod(0o755)
        os.replace(fresh, self.bin / name)

    def wrap(self, name: str, *argv: object, **environment: object) -> None:
        settings = "".join(f"export {key}={shlex.quote(str(value))}\n" for key, value in environment.items())
        self.write(name, f"#!/bin/sh\n{settings}exec {shlex.join(str(part) for part in argv)} \"$@\"\n".encode())

    def clone(self, url: str, name: str) -> Path:
        folder = self.root / "src" / name
        if (folder / ".git").is_dir():
            self.run("git", "-C", folder, "fetch", "-q", "--depth", "1", "origin", "HEAD")
            self.run("git", "-C", folder, "reset", "-q", "--hard", "FETCH_HEAD")
        else:
            shutil.rmtree(folder, ignore_errors=True)
            folder.parent.mkdir(parents=True, exist_ok=True)
            partial = folder.with_name(f".{name}.nuevo")
            shutil.rmtree(partial, ignore_errors=True)
            self.run("git", "clone", "-q", "--depth", "1", url, partial)
            partial.rename(folder)
        return folder

    def environment(self, name: str, version: str, packages: list[str]) -> Path:
        """An own Python environment, with the version of Python that the tool asks for.

        Never the one of the system: without its headers some packages do not build.
        """
        uv, folder = self.root / "uv" / "bin" / "uv", self.root / "python" / name
        settings = {"UV_PYTHON_INSTALL_DIR": str(self.root / "pythons"), "UV_CACHE_DIR": str(self.root / "cache"),
                    "UV_PYTHON_PREFERENCE": "only-managed", "UV_NO_CONFIG": "1", "UV_LINK_MODE": "copy"}
        self.run(uv, "venv", "-q", "--clear", "--python", version, folder, **settings)
        self.run(uv, "pip", "install", "-q", "--python", folder / "bin" / "python", *packages, **settings)
        return folder / "bin"

    def prepare_python(self) -> None:
        folder = self.root / "uv"
        venv.create(folder, with_pip=True, clear=True)
        self.run(folder / "bin" / "python", "-m", "pip", "install", "-q", "--disable-pip-version-check", "uv")

    # ── One method for each kind of source ───────────────────────────────────

    def release(self, name: str) -> None:
        if not MACHINE:
            raise ToolError(f"no hay versión oficial para {platform.machine()}")
        if name in RELEASES:
            repository, archive, sums, program = RELEASES[name]
            latest = _get(f"https://github.com/{repository}/releases/latest")[1]
            tag = re.fullmatch(rf"https://github\.com/{re.escape(repository)}/releases/tag/(v?[0-9][\w.+-]*)", latest, re.IGNORECASE)
            if not tag:
                raise ToolError("no se encontró la última versión")
            words = {"v": tag[1].removeprefix("v"), "m": MACHINE, "x86": {"amd64": "x86_64"}.get(MACHINE, MACHINE),
                     "x64": {"amd64": "x64"}.get(MACHINE, MACHINE)}
            base, archive = f"https://github.com/{repository}/releases/download/{tag[1]}/", archive.format(**words)
            expected = _expected(_get(base + sums.format(**words), 1024 * 1024)[0].decode("utf-8", "replace"), archive)
            url = base + archive
        elif (name, MACHINE) in PINNED:
            (url, expected), program = PINNED[name, MACHINE], name
        else:
            raise ToolError(f"no hay versión oficial para {MACHINE}")
        content = _get(url)[0]
        if hashlib.sha256(content).hexdigest() != expected:
            raise ToolError("la descarga no coincide con la suma publicada; no se instaló")
        self.write(name, _program(content, program))

    def python(self, name: str) -> None:
        version, packages, programs = PYTHON[name]
        folder = self.environment(name, version, packages)
        if name == "impacket-secretsdump":
            programs = {f"impacket-{path.stem}": path.name for path in folder.glob("*.py")}
        for command, program in programs.items():
            if not (folder / program).is_file():
                raise ToolError(f"no apareció el programa {program}")
            self.wrap(command, folder / program)

    def script(self, name: str) -> None:
        url, program, interpreter, requirements = SCRIPTS[name]
        folder, settings = self.clone(url, name), {}
        if requirements:
            interpreter = self.environment(name, "3.12", ["-r", str(folder / requirements)]) / interpreter
        if name == "whatweb":
            # Recent versions of Ruby no longer include the last three.
            settings = self.gems("addressable", "json", "getoptlong", "resolv-replace", "cgi")
        if name == "dnsenum":  # only where the distribution has neither the tool nor these modules
            modules = self.root / "perl"
            self.run("cpanm", "-q", "--notest", "-L", modules, "String::Random", "Net::Netmask")
            settings = {"PERL5LIB": modules / "lib" / "perl5"}
        if name == "searchsploit":
            config = folder / ".searchsploit_rc"
            config.write_text(config.read_text(encoding="utf-8").replace('"/opt/exploitdb"', f'"{folder}"'), encoding="utf-8")
        self.wrap(name, interpreter, folder / program, **settings)
        if name == "whatweb":
            self.run(self.bin / name, "--version", timeout=60)

    def gems(self, *names: str) -> dict[str, Path]:
        folder = self.root / "ruby"
        settings = {"GEM_HOME": folder, "GEM_PATH": folder}
        self.run("gem", "install", "--no-document", "--conservative", "--install-dir", folder, "--bindir", folder / "bin",
                 *names, **{key: str(value) for key, value in settings.items()})
        return settings

    def wpscan(self) -> None:
        version = subprocess.run(["ruby", "-e", "print RUBY_VERSION"], capture_output=True, text=True, timeout=60, check=False).stdout
        modern = tuple(int(n) for n in re.findall(r"\d+", version)[:2]) >= (3, 3)
        settings = self.gems("wpscan" if modern else "wpscan:3.8.28")  # the last one for older Ruby
        self.wrap("wpscan", "ruby", self.root / "ruby" / "bin" / "wpscan", **settings)

    def seclists(self) -> None:
        self.clone("https://github.com/danielmiessler/SecLists.git", "seclists")

    def install(self, name: str) -> None:
        if name in PYTHON:
            self.python(name)
        elif name in SCRIPTS:
            self.script(name)
        elif name in OTHERS:
            getattr(self, name)()
        else:
            self.release(name)

    def installed(self, name: str) -> bool:
        return (self.root / "src" / name / ".git").is_dir() if name == "seclists" else os.access(self.bin / name, os.X_OK)


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Instala herramientas desde sus fuentes oficiales")
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--update", action="store_true", help="vuelve a instalar las que ya están")
    parser.add_argument("tools", nargs="+", choices=NAMES, metavar="HERRAMIENTA")
    options = parser.parse_args(arguments)
    installer = Installer(options.root.absolute())
    pending = [name for name in dict.fromkeys(options.tools) if options.update or not installer.installed(name)]
    if any(name in PYTHON or SCRIPTS.get(name, (None,))[-1] for name in pending):
        try:
            installer.prepare_python()
        except (ToolError, OSError, subprocess.SubprocessError) as exc:
            print(f"! No se pudo preparar uv: {exc}")

    def attempt(name: str) -> bool:
        try:
            installer.install(name)
        except (ToolError, OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as exc:
            print(f"! {name}: {exc}", flush=True)
            return False
        print(f"+ {name}", flush=True)
        return True

    # The gems share a folder, so they go one after another; the rest, four at a time.
    ruby = [name for name in pending if name in ("wpscan", "whatweb")]
    with ThreadPoolExecutor(4) as pool:
        results = [*pool.map(attempt, [name for name in pending if name not in ruby]), *map(attempt, ruby)]
    shutil.rmtree(installer.root / "cache", ignore_errors=True)
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
