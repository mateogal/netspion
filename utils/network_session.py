# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Journaled, task-owned network changes for the authorized lab AP workflow.

Only add/delete the session's rules and address. Never restore an entire host
iptables snapshot: unrelated rules may have changed while the AP was running.
"""

from __future__ import annotations

import json
import os
import re
import threading
import uuid
from contextlib import contextmanager
from pathlib import Path
from subprocess import SubprocessError

from utils import run_task as rt
from utils.storage import atomic_write, contained_path, private_directory, private_open
from utils.validation import valid_interface


_JOURNAL_LOCK = threading.RLock()
_JOURNAL_LOCK_STATE = threading.local()


@contextmanager
def _journal_lock(directory: Path):
    """Serialize every journal read/mutation across Kali CLIs.

    flock is attached to an open file description, not a Python thread. Reusing
    a lock in an apply-failure or task-exit callback must therefore reuse the
    outer descriptor rather than opening/locking the same file a second time.
    """
    key = str(directory.resolve())
    with _JOURNAL_LOCK:
        held = getattr(_JOURNAL_LOCK_STATE, "held", None)
        if held is None:
            held = _JOURNAL_LOCK_STATE.held = set()
        if key in held:
            yield
            return
        with private_open(directory / ".network-session.lock", "a") as handle:
            if os.name != "nt":
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            held.add(key)
            try:
                yield
            finally:
                held.remove(key)
                if os.name != "nt":
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


class NetworkSession:
    AP_ADDRESS = "192.168.2.1/24"
    AP_NETWORK = "192.168.2.0/24"
    FORWARDING_PATH = Path("/proc/sys/net/ipv4/ip_forward")

    def __init__(self, directory: Path, ap_interface: str, uplink: str):
        if not valid_interface(ap_interface) or not valid_interface(uplink) or ap_interface == uplink:
            raise ValueError("AP and uplink must be different valid interfaces")
        self.directory = private_directory(directory)
        self.session_id = uuid.uuid4().hex
        self.path = self.directory / f"network-session-{self.session_id}.json"
        self._lock = threading.RLock()
        self._rollback_active = False
        self.data = {
            "schema": 1, "session_id": self.session_id, "status": "new",
            "ap_interface": ap_interface, "uplink": uplink,
            "task_ids": [], "pending_rules": [], "address_added": False,
            "link_changed": False, "forwarding_changed": False,
            "original_up": None, "original_addresses": [], "original_forwarding": None,
        }

    @classmethod
    def load(cls, path: Path, directory: Path) -> "NetworkSession":
        path = contained_path(path, directory)
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 65536:
            raise ValueError("Invalid network recovery journal")
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Invalid network recovery journal object")
        session_id = data.get("session_id", "")
        if data.get("schema") != 1 or not isinstance(session_id, str) or not re.fullmatch(r"[a-f0-9]{32}", session_id):
            raise ValueError("Unsupported network recovery journal")
        if path.name != f"network-session-{session_id}.json":
            raise ValueError("Recovery journal identity mismatch")
        session = cls(directory, data.get("ap_interface", ""), data.get("uplink", ""))
        valid_rules = session.rules(session_id)
        pending = data.get("pending_rules", [])
        if not isinstance(pending, list) or any(rule not in valid_rules for rule in pending):
            raise ValueError("Recovery journal contains unexpected firewall commands")
        task_ids = data.get("task_ids", [])
        if not isinstance(task_ids, list) or any(not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,160}", value) for value in task_ids):
            raise ValueError("Invalid recovery task IDs")
        if data.get("original_forwarding") not in (None, "0", "1"):
            raise ValueError("Invalid saved forwarding state")
        if data.get("forwarding_changed") and data.get("original_forwarding") not in ("0", "1"):
            raise ValueError("Missing saved forwarding state")
        for key in ("address_added", "link_changed", "forwarding_changed"):
            if not isinstance(data.get(key), bool):
                raise ValueError("Invalid recovery change flags")
        if data.get("status") not in {"new", "applying", "active", "restoring", "restore_failed", "restored"}:
            raise ValueError("Invalid recovery status")
        session.session_id, session.path, session.data = session_id, path, data
        return session

    def rules(self, session_id: str | None = None) -> list[list[str]]:
        ap, uplink = self.data["ap_interface"], self.data["uplink"]
        tag = ["-m", "comment", "--comment", "netspion:" + (session_id or self.session_id)]
        return [
            ["-t", "nat", "POSTROUTING", "-s", self.AP_NETWORK, "-o", uplink, *tag, "-j", "MASQUERADE"],
            ["FORWARD", "-i", ap, "-o", uplink, "-s", self.AP_NETWORK, *tag, "-j", "ACCEPT"],
            ["FORWARD", "-i", uplink, "-o", ap, "-d", self.AP_NETWORK, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", *tag, "-j", "ACCEPT"],
            ["INPUT", "-i", ap, "-s", self.AP_NETWORK, "-d", "192.168.2.1", "-p", "tcp", "--dport", "80", *tag, "-j", "ACCEPT"],
            ["INPUT", "-i", ap, "-s", self.AP_NETWORK, "-d", "192.168.2.1", "-p", "udp", "--dport", "53", *tag, "-j", "ACCEPT"],
            # DHCP discovery has source 0.0.0.0 and broadcast destination.
            ["INPUT", "-i", ap, "-p", "udp", "--sport", "68", "--dport", "67", *tag, "-j", "ACCEPT"],
            ["-t", "nat", "PREROUTING", "-i", ap, "-s", self.AP_NETWORK, "-p", "tcp", "--dport", "80", *tag, "-j", "DNAT", "--to-destination", "192.168.2.1:80"],
        ]

    @staticmethod
    def _iptables(operation: str, rule: list[str]) -> list[str]:
        split = 2 if rule[:1] == ["-t"] else 0
        return ["iptables", "-w", "5", *rule[:split], operation, *rule[split:]]

    @staticmethod
    def _run(argv: list[str], *, check: bool = True):
        result = rt.normalCapture(argv, timeout=15)
        if check and result.returncode:
            raise RuntimeError(f"Network command failed: {argv[0]} (exit {result.returncode})")
        return result

    def _save(self) -> None:
        atomic_write(self.path, json.dumps(self.data, indent=2))

    def apply(self) -> None:
        with _journal_lock(self.directory):
            self._apply_locked()

    def _apply_locked(self) -> None:
        with self._lock:
            if self.data["status"] != "new":
                raise ValueError("Network session was already applied")
            for journal in self.directory.glob("network-session-*.json"):
                other = self.load(journal, self.directory)
                if other.data["status"] != "restored":
                    raise RuntimeError("An AP network session needs cleanup first; use restore_network")
            ap = self.data["ap_interface"]
            info = json.loads(self._run(["ip", "-j", "address", "show", "dev", ap]).stdout)
            if not isinstance(info, list) or len(info) != 1 or not isinstance(info[0], dict):
                raise ValueError("Cannot read AP interface state")
            self._run(["ip", "-j", "link", "show", "dev", self.data["uplink"]])
            addresses = [f"{entry['local']}/{entry['prefixlen']}" for entry in info[0].get("addr_info", []) if entry.get("family") == "inet"]
            self.data["original_addresses"] = addresses
            self.data["original_up"] = "UP" in info[0].get("flags", [])
            forwarding = self.FORWARDING_PATH.read_text(encoding="ascii").strip()
            if forwarding not in {"0", "1"}:
                raise ValueError("Invalid current IPv4 forwarding state")
            self.data["original_forwarding"] = forwarding
            self.data["status"] = "applying"
            self._save()
            try:
                if not self.data["original_up"]:
                    self.data["link_changed"] = True
                    self._save()
                    self._run(["ip", "link", "set", "dev", ap, "up"])
                if self.AP_ADDRESS not in addresses:
                    self.data["address_added"] = True
                    self._save()
                    self._run(["ip", "address", "add", self.AP_ADDRESS, "dev", ap])
                for rule in self.rules():
                    # Journal before mutation: a crash between successful add
                    # and saving must still be recoverable.
                    self.data["pending_rules"].append(rule)
                    self._save()
                    self._run(self._iptables("-A", rule))
                if forwarding == "0":
                    self.data["forwarding_changed"] = True
                    self._save()
                    self.FORWARDING_PATH.write_text("1\n", encoding="ascii")
                self.data["status"] = "active"
                self._save()
            except BaseException:
                self.rollback()
                raise

    def add_task(self, record) -> None:
        if record is None:
            raise RuntimeError("AP service failed to start")
        try:
            with _journal_lock(self.directory), self._lock:
                self._reload_journal()
                if self.data["status"] != "active":
                    raise RuntimeError("AP network session stopped while its service was starting")
                self.data["task_ids"].append(record.task_id)
                self._save()
        except BaseException:
            # A service whose ID could not be persisted must not outlive the
            # session, including unreadable/deleted journals and interruption.
            rt.endProcess(record.task_id)
            raise

    def _reload_journal(self) -> None:
        """Refresh authority while holding _journal_lock, never trust stale data."""
        if self.path.exists():
            latest = self.load(self.path, self.directory)
            self.data = latest.data
        elif self.data["status"] not in {"new", "restored"}:
            raise ValueError("Network recovery journal is missing; refusing stale cleanup")

    def rollback(self) -> list[str]:
        """Idempotent under service-exit callbacks, explicit stop and retries."""
        with _journal_lock(self.directory), self._lock:
            if self._rollback_active:
                return []
            self._rollback_active = True
            try:
                self._reload_journal()
                return self._rollback_locked()
            finally:
                self._rollback_active = False

    def _rollback_locked(self) -> list[str]:
        """Attempt every undo, retain failed operations for explicit retry."""
        with self._lock:
            if self.data["status"] == "restored":
                return []
            errors: list[str] = []
            self.data["status"] = "restoring"
            try:
                self._save()
            except OSError as exc:
                # Disk exhaustion must not prevent best-effort network undo.
                errors.append(f"recovery journal: {type(exc).__name__}")
            for task_id in list(reversed(self.data["task_ids"])):
                try:
                    record = next((record for record in rt.list_processes() if record.task_id == task_id), None)
                    if record is None or record.status == "unknown":
                        raise RuntimeError("Session task identity is unavailable; inspect its process manually")
                    if record and record.status == "running" and not rt.endProcess(task_id):
                        raise RuntimeError("Could not stop session task")
                    self.data["task_ids"].remove(task_id)
                    self._save()
                except (OSError, ValueError, RuntimeError, SubprocessError) as exc:
                    errors.append(f"task {task_id}: {type(exc).__name__}")
            for rule in list(reversed(self.data["pending_rules"])):
                try:
                    present = self._run(self._iptables("-C", rule), check=False)
                    if present.returncode == 0:
                        self._run(self._iptables("-D", rule))
                    elif present.returncode != 1:
                        raise RuntimeError("Cannot establish whether session rule exists")
                    self.data["pending_rules"].remove(rule)
                    self._save()
                except (OSError, ValueError, RuntimeError, SubprocessError) as exc:
                    errors.append(f"firewall: {type(exc).__name__}")
            ap = self.data["ap_interface"]
            if self.data["address_added"]:
                try:
                    info = json.loads(self._run(["ip", "-j", "address", "show", "dev", ap]).stdout)
                    present = any(entry.get("local") == "192.168.2.1" and entry.get("prefixlen") == 24 for item in info for entry in item.get("addr_info", []))
                    if present:
                        self._run(["ip", "address", "del", self.AP_ADDRESS, "dev", ap])
                    self.data["address_added"] = False
                    self._save()
                except (OSError, ValueError, RuntimeError, SubprocessError) as exc:
                    errors.append(f"AP address: {type(exc).__name__}")
            if self.data["link_changed"]:
                try:
                    self._run(["ip", "link", "set", "dev", ap, "down"])
                    self.data["link_changed"] = False
                    self._save()
                except (OSError, ValueError, RuntimeError, SubprocessError) as exc:
                    errors.append(f"AP link: {type(exc).__name__}")
            if self.data["forwarding_changed"]:
                try:
                    self.FORWARDING_PATH.write_text(self.data["original_forwarding"] + "\n", encoding="ascii")
                    self.data["forwarding_changed"] = False
                    self._save()
                except OSError as exc:
                    errors.append(f"IPv4 forwarding: {type(exc).__name__}")
            self.data["status"] = "restore_failed" if errors else "restored"
            try:
                self._save()
            except OSError as exc:
                self.data["status"] = "restore_failed"
                errors.append(f"recovery journal: {type(exc).__name__}")
            return errors
