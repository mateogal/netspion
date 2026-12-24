# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Render isolated lab portal sessions without shell templates or key logs."""

from __future__ import annotations

import base64
import html
import json
from pathlib import Path
import shutil
import uuid

from utils.storage import atomic_write, private_directory, contained_path
from utils import run_task as rt


ASSETS = Path(__file__).resolve().parent / "captive_portal"


def prepare_portal(results_dir: Path, portal: str, ssid: str, capture: Path) -> Path:
    """Build one private, standalone session and return its lighttpd config."""
    choices = {path.name: path for path in (ASSETS / "portals").iterdir()
               if path.is_dir() and not path.is_symlink()}
    if portal not in choices:
        raise ValueError("Select one of the listed portal names")
    if not ssid or len(ssid.encode("utf-8")) > 32 or any(c in ssid for c in "\r\n\x00"):
        raise ValueError("SSID must be one line of 1..32 UTF-8 bytes")
    capture = capture.expanduser().resolve(strict=True)
    if not capture.is_file():
        raise ValueError("capfile must be an existing capture file")
    directory = private_directory(results_dir / ("portal-" + uuid.uuid4().hex[:12]))
    webroot = directory / "www"
    shutil.copytree(choices[portal], webroot)
    for path in webroot.rglob("*"):
        if path.is_symlink():
            raise ValueError("Portal assets must not contain symlinks")
        path.chmod(0o700 if path.is_dir() else 0o600)
    webroot.chmod(0o700)
    index = webroot / "index.html"
    if index.exists():
        atomic_write(index, index.read_text(encoding="utf-8").replace("WIFI_SSID", html.escape(ssid, quote=True)))
    state = directory / "portal.json"
    atomic_write(state, json.dumps({"ssid": ssid, "capture": str(capture),
                                   "directory": str(directory), "success": str(directory / "success.json")}))
    encoded = base64.b64encode(str(state).encode("utf-8")).decode("ascii")
    endpoint = (ASSETS / "check.php").read_text(encoding="utf-8")
    atomic_write(webroot / "check.php", endpoint.replace("NETSPION_CONFIG_BASE64", encoded))
    template = (ASSETS / "lighttpd.conf").read_text(encoding="utf-8")
    replacements = {"DOCUMENT_ROOT": str(webroot), "PHP_SOCKET": str(directory / "php.socket"),
                    "PID_FILE": str(directory / "lighttpd.pid")}
    for key, value in replacements.items():
        template = template.replace("@" + key + "@", json.dumps(value, ensure_ascii=False))
    config = directory / "lighttpd.conf"
    atomic_write(config, template)
    return config


def cleanup_candidates(directory: Path) -> None:
    """Remove only transient candidates from a stopped session, never its assets."""
    directory = contained_path(directory, rt.get_results_root())
    for candidate in directory.glob(".candidate-*"):
        contained_path(candidate, directory)
        if candidate.is_file() and not candidate.is_symlink():
            candidate.unlink()


def recover_portals(shell) -> None:
    """Recover transient material after a crash without touching active sessions."""
    records = rt.list_processes()
    for directory in Path(shell.resultsPath).glob("portal-*"):
        if not directory.is_dir() or directory.is_symlink():
            continue
        config = str(directory / "lighttpd.conf")
        matching = [record for record in records if config in record.command]
        if any(record.status in {"running", "unknown"} for record in matching):
            shell.poutput(f"Not cleaning {directory.name}: task identity may still be active.")
            continue
        cleanup_candidates(directory)


def start_portal(shell):
    """Start only the session's server; never tail credential material."""
    if not shell.ssid or not shell.capfile:
        shell.perror("Set ssid and capfile first (existing lab WPA capture).")
        return None
    choices = sorted(path.name for path in (ASSETS / "portals").iterdir()
                     if path.is_dir() and not path.is_symlink())
    shell.poutput("Available lab portals: " + ", ".join(choices))
    portal = input("Portal name: ").strip()
    shell.poutput("This HTTP lab portal verifies candidates in memory/temporary storage. Use disposable lab keys only.")
    if input("Start on AP address 192.168.2.1? [yes/no]: ").strip().lower() != "yes":
        return None
    try:
        config = prepare_portal(Path(shell.resultsPath), portal, shell.ssid, Path(shell.capfile))
    except (OSError, ValueError) as exc:
        shell.perror(f"Portal configuration failed: {exc}")
        return None
    record = shell.run(["lighttpd", "-D", "-f", str(config)])
    if record is not None:
        rt.register_cleanup(record.task_id, lambda: cleanup_candidates(config.parent))
        session = getattr(shell, "_network_session", None)
        if session is not None:
            try:
                session.add_task(record)
                rt.register_cleanup(record.task_id, session.rollback)
            except (OSError, RuntimeError):
                rt.endProcess(record.task_id)
                shell.perror("AP session stopped or its journal could not be updated; portal stopped.")
                return None
        shell.poutput(f"Portal task {record.task_id}. Success signal: {config.parent / 'success.json'}")
        shell.poutput("Stop using end_process <task_id>; stop_rogue_ap also restores AP networking.")
    return record
