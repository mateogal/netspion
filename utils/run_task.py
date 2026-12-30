# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Safe process execution and supervision for Netspion.

All external tools should be started through this module.  Commands are argv
lists (never interpolated shell strings), output is written to per-task logs,
and a small JSON registry allows completed tasks to be inspected later.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import time
import threading
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from . import string_format as sf
from .scope import ScopeError, enforce
from .storage import atomic_write, contained_path, private_directory, private_open


def _default_results_root() -> Path:
    env = os.environ.get("NETSPION_RESULTS_DIR")
    if env:
        return Path(env)
    if os.name == "nt":
        return Path(os.environ.get("TEMP", "C:\\Temp")) / "netspion"
    return Path("/tmp/netspion")


DEFAULT_RESULTS_ROOT = _default_results_root()
PROCESS_DIR = DEFAULT_RESULTS_ROOT / "processes"
VALID_MODES = {"background", "terminal"}
_EXECUTION_MODE = "background"
_SENSITIVE_FLAGS = {
    "-p",
    "--password",
    "--passwd",
    "--hash",
    "--hashes",
    "-hashes",
    "--cookie",
    "--cookie-string",
    "--data",
    "-h",  # netexec/crackmapexec -H (matched case-insensitively)
    "--pw-nt-hash",
    "--api-key",
    "--token",
    "--access-token",
    "--authorization",
    "--header",
    "--headers",
    "-header",
    "-headers",
    "-H",
}
# In these tools -p is a port or a payload name. Hiding it would also blank the
# same text throughout the captured output.
_PUBLIC_P_TOOLS = {"nmap", "nc", "ncat", "netcat", "msfvenom"}
# Short options that carry a secret only in these tools (lower case).
_TOOL_SECRETS = {"ffuf": {"-b", "-d"}, "gobuster": {"--cookies"}, "wpscan": {"--api-token", "--http-auth"},
                 "whatweb": {"-c"}}
_PROJECT_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,60}")
_MAX_METADATA = 65536
_NTLM_RE = re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{32}(?![0-9a-f])")


@dataclass(frozen=True)
class LaunchContext:
    """Project that owns a launch, and the scope file that authorizes it."""

    project: str
    scope_file: Path
    action: str = ""  # "module.action" of the service layer, only to label the task


_CONTEXT: LaunchContext | None = None


def set_launch_context(context: LaunchContext | None) -> None:
    """Select the project for later launches of this process (CLI)."""
    global _CONTEXT
    _CONTEXT = context


def get_launch_context() -> LaunchContext | None:
    return _CONTEXT


@dataclass
class ProcessRecord:
    task_id: str
    pid: int
    command: list[str]
    mode: str
    started_at: str
    stdout_path: str
    stderr_path: str
    status: str = "running"
    returncode: int | None = None
    ended_at: str | None = None
    process_start_marker: str | None = None
    supervised: bool = False
    project: str | None = None
    action: str = ""
    _process: subprocess.Popen | None = field(default=None, repr=False, compare=False)
    _stdout_handle: object | None = field(default=None, repr=False, compare=False)
    _stderr_handle: object | None = field(default=None, repr=False, compare=False)

    def public_dict(self) -> dict:
        return {
            "task_id": self.task_id,
            "pid": self.pid,
            "command": self.command,
            "mode": self.mode,
            "started_at": self.started_at,
            "stdout_path": self.stdout_path,
            "stderr_path": self.stderr_path,
            "status": self.status,
            "returncode": self.returncode,
            "ended_at": self.ended_at,
            "process_start_marker": self.process_start_marker,
            "supervised": self.supervised,
            "project": self.project,
            "action": self.action,
        }


# Task identity must not collapse when the OS reuses a PID.
PROCS: dict[str, ProcessRecord] = {}
_LIFECYCLE_LOCK = threading.RLock()
_CLEANUP_CALLBACKS: dict[str, list] = {}


def register_cleanup(task_id: str, callback) -> None:
    """Run an idempotent resource rollback when a task reaches a final state."""
    with _LIFECYCLE_LOCK:
        record = PROCS.get(task_id)
        if record is None:
            raise ValueError("Cleanup requires a task owned by this session")
        _CLEANUP_CALLBACKS.setdefault(task_id, []).append(callback)
    _refresh(record)


def _run_cleanup(record: ProcessRecord) -> None:
    if record.status == "running":
        return
    with _LIFECYCLE_LOCK:
        callbacks = _CLEANUP_CALLBACKS.pop(record.task_id, [])
    for callback in callbacks:
        try:
            callback()
        except Exception as exc:
            print(sf.fail(f"Task cleanup failed ({type(exc).__name__}); use restore_network to retry."))


def _watch_process(record: ProcessRecord) -> None:
    while record.status == "running":
        try:
            _refresh(record)
        except OSError:
            # The live Popen still owns the process even if metadata storage
            # temporarily fails. Never terminate a tool on a logging error.
            pass
        time.sleep(0.2)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _validate_command(command: Sequence[object]) -> list[str]:
    if isinstance(command, (str, bytes)) or not isinstance(command, Sequence):
        raise TypeError("command must be a non-empty argv sequence, not a shell string")
    if any(not isinstance(part, (str, os.PathLike, int, float)) for part in command):
        raise TypeError("argv elements must be strings, paths or numbers (no nested sequences)")
    argv = [os.fspath(part) if isinstance(part, os.PathLike) else str(part) for part in command]
    if not argv or not argv[0].strip():
        raise ValueError("command must contain an executable")
    if any("\x00" in part for part in argv):
        raise ValueError("command arguments cannot contain NUL bytes")
    return argv


def program_name(command: Sequence[str]) -> str:
    """Name of the tool, also when the command was run on another system."""
    return re.split(r"[\\/]", command[0])[-1]


def sensitive_flags(command: Sequence[str]) -> set[str]:
    """Lower-case options of this command whose value is a secret."""
    tool = program_name(command).lower().removesuffix(".exe") if command else ""
    flags = _SENSITIVE_FLAGS | _TOOL_SECRETS.get(tool, set())
    return flags - {"-p"} if tool in _PUBLIC_P_TOOLS else flags


def redact_command(command: Sequence[str]) -> list[str]:
    redacted: list[str] = []
    hide_next = False
    flags = sensitive_flags(command)
    for part in command:
        if hide_next:
            redacted.append("<redacted>")
            hide_next = False
            continue
        lowered = part.lower()
        if lowered in flags:
            redacted.append(part)
            hide_next = True
            continue
        if any(lowered.startswith(flag + "=") for flag in flags):
            redacted.append(part.split("=", 1)[0] + "=<redacted>")
            continue
        # NTLM material is often embedded in DOMAIN/user%:HASH strings.
        part = _NTLM_RE.sub("<redacted>", part)
        part = re.sub(r"(://)[^/@\s]+@", r"\1<redacted>@", part)
        if "://" not in part:
            # Impacket target form DOMAIN/user:password@host; split at the
            # final @ because passwords may themselves contain @ or /.
            prefix, separator, host = part.rpartition("@")
            if separator and ":" in prefix:
                identity = prefix.split(":", 1)[0]
                part = identity + ":<redacted>@" + host
        part = re.sub(r"(?i)([?&](?:token|password|api[_-]?key|access_token)=)[^&#]*", r"\1<redacted>", part)
        part = re.sub(r"(?i)(authorization[:=]\s*).+", r"\1<redacted>", part)
        # SMB-style DOMAIN/user%password credentials.
        part = re.sub(r"(%).+", r"\1<redacted>", part) if "/" in part else part
        redacted.append(part)
    return redacted


_redact_command = redact_command  # compatibility for old integrations


def format_command(command: Sequence[str]) -> str:
    return shlex.join(redact_command(command))


def terminal_text(text: str) -> str:
    """The text on one line. It may come from somebody else's copy, so nothing in it can control the terminal."""
    return "".join(char if char.isprintable() else " " for char in text)


def _safe_stem(executable: str) -> str:
    stem = Path(executable).name or "task"
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", stem)[:48]


def _task_paths(command: Sequence[str], save_path: str | os.PathLike | None) -> tuple[str, Path, Path]:
    root = private_directory(get_results_root())
    directory = contained_path(Path(save_path) if save_path else PROCESS_DIR, root)
    for component in (*reversed(directory.parents), directory):
        if component.is_relative_to(root):
            private_directory(component)
    task_id = f"{datetime.now().strftime('%Y%m%dT%H%M%S')}-{_safe_stem(command[0])}-{uuid.uuid4().hex[:8]}"
    return task_id, directory / f"{task_id}.out.log", directory / f"{task_id}.err.log"


def _metadata_path(record: ProcessRecord) -> Path:
    return PROCESS_DIR / f"{record.task_id}.json"


def _write_metadata(record: ProcessRecord) -> None:
    path = _metadata_path(record)
    contained_path(path, get_results_root())
    atomic_write(path, json.dumps(record.public_dict(), indent=2))


def _linux_start_marker(pid: int) -> str | None:
    try:
        # Field 22 in /proc/<pid>/stat disambiguates PID reuse.
        content = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        # comm (field 2) may itself contain spaces and parentheses.
        return content.rsplit(")", 1)[1].split()[19]
    except (OSError, IndexError):
        return None


def _pid_matches(pid: int, marker: str | None) -> bool:
    if pid <= 0:
        return False
    # A persisted PID without a platform identity is never authority to signal.
    return bool(sys.platform.startswith("linux") and marker and _linux_start_marker(pid) == marker)


def _close_handles(record: ProcessRecord) -> None:
    for handle in (record._stdout_handle, record._stderr_handle):
        if handle and not handle.closed:
            handle.close()


def _refresh(record: ProcessRecord) -> ProcessRecord:
    try:
        with _LIFECYCLE_LOCK:
            return _refresh_unlocked(record)
    finally:
        # Releasing resources must not depend on successfully persisting status.
        _run_cleanup(record)


def _refresh_unlocked(record: ProcessRecord) -> ProcessRecord:
    if record.status != "running":
        return record
    if record._process is not None:
        returncode = record._process.poll()
        if returncode is None:
            return record
        record.returncode = returncode
    elif _pid_matches(record.pid, record.process_start_marker):
        return record
    else:
        # Do not invent a successful exit after losing an observable process.
        record.status = "unknown"
    if record.status != "unknown":
        record.status = ("completed" if record.returncode == 0 else
                         "terminated" if record.returncode is not None and record.returncode < 0 else "failed")
    record.ended_at = record.ended_at or _utc_now()
    _close_handles(record)
    _write_metadata(record)
    return record


def get_results_root() -> Path:
    return DEFAULT_RESULTS_ROOT


def set_execution_mode(mode: str) -> str:
    """Set the process mode used by subsequent ``runBackground`` calls."""
    global _EXECUTION_MODE
    normalized = mode.strip().lower()
    aliases = {"b": "background", "n": "terminal", "new": "terminal", "t": "terminal"}
    normalized = aliases.get(normalized, normalized)
    if normalized not in VALID_MODES:
        raise ValueError("mode must be 'background' (B) or 'terminal' (N)")
    _EXECUTION_MODE = normalized
    return normalized


def get_execution_mode() -> str:
    return _EXECUTION_MODE


def _popen_session_kwargs() -> dict:
    if os.name == "nt":
        return {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
    return {"start_new_session": True}


def _register_process(
    process: subprocess.Popen,
    command: list[str],
    mode: str,
    task_id: str,
    stdout_path: Path,
    stderr_path: Path,
    stdout_handle=None,
    stderr_handle=None,
    *,
    watch: bool = True,
    supervised: bool = False,
    project: str | None = None,
    action: str = "",
) -> ProcessRecord:
    record = ProcessRecord(
        task_id=task_id,
        pid=process.pid,
        command=_redact_command(command),
        mode=mode,
        started_at=_utc_now(),
        stdout_path=str(stdout_path),
        stderr_path=str(stderr_path),
        process_start_marker=_linux_start_marker(process.pid),
        supervised=supervised,
        project=project,
        action=action,
        _process=process,
        _stdout_handle=stdout_handle,
        _stderr_handle=stderr_handle,
    )
    PROCS[record.task_id] = record
    _write_metadata(record)
    print(
        f"Task: {record.task_id} || PID: {record.pid} || "
        f"Command: {shlex.join(record.command)} || {sf.info('STARTED')}"
    )
    print(f"Logs: {record.stdout_path} | {record.stderr_path}")
    if watch:
        threading.Thread(target=_watch_process, args=(record,), daemon=True,
                         name=f"netspion-{record.task_id}").start()
    return record


def _working_directory(cwd: str | os.PathLike | None) -> str | None:
    if cwd is None:
        return None
    try:
        directory = Path(cwd).expanduser().resolve(strict=True)
    except OSError as exc:
        raise ValueError("Working directory must exist and be accessible") from exc
    if not directory.is_dir():
        raise ValueError("Working directory must be an existing directory")
    return str(directory)


def _start_background(command: Sequence[object], save_path=None, *, cwd=None,
                      context: LaunchContext | None = None) -> ProcessRecord:
    if os.name != "nt" and sys.platform.startswith("linux"):
        return _start_worker(command, save_path, cwd=cwd, mode="background", context=context)
    argv = _validate_command(command)
    working_directory = _working_directory(cwd)
    enforce(argv, working_directory, context.scope_file if context else None)
    task_id, stdout_path, stderr_path = _task_paths(argv, save_path)
    stdout_handle = private_open(stdout_path)
    try:
        stderr_handle = private_open(stderr_path)
    except BaseException:
        stdout_handle.close()
        raise
    try:
        process = subprocess.Popen(
            argv,
            stdout=stdout_handle,
            stderr=stderr_handle,
            stdin=subprocess.DEVNULL,
            text=True,
            cwd=working_directory,
            **_popen_session_kwargs(),
        )
    except Exception:
        stdout_handle.close()
        stderr_handle.close()
        raise
    try:
        return _register_process(
            process, argv, "background", task_id, stdout_path, stderr_path, stdout_handle, stderr_handle,
            project=context.project if context else None,
            action=context.action if context else "",
        )
    except BaseException:
        # Registration is part of starting a task. Never leave an unregistered
        # tool running if metadata cannot be created or the launch is interrupted.
        PROCS.pop(task_id, None)
        try:
            if process.poll() is None:
                try:
                    if os.name == "nt":
                        process.terminate()
                    else:
                        os.killpg(process.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    if os.name == "nt":
                        process.kill()
                    else:
                        os.killpg(process.pid, signal.SIGKILL)
                    process.wait(timeout=2.0)
        finally:
            stdout_handle.close()
            stderr_handle.close()
        raise


def _terminal_command(worker_argv: Sequence[str]) -> list[str]:
    """Build an emulator argv; the tool itself is transferred over private IPC."""
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Terminal mode requires Kali/Linux; use exec_mode background on this platform")
    configured = os.environ.get("NETSPION_TERMINAL")
    if configured:
        candidates = [configured]
    else:
        candidates = ["qterminal", "x-terminal-emulator", "gnome-terminal", "ptyxis", "kgx", "konsole", "xfce4-terminal", "xterm"]

    terminal = next((c for c in candidates if c and shutil.which(c)), None)
    if not terminal:
        raise RuntimeError(
            "no supported terminal emulator found; set NETSPION_TERMINAL or use background mode"
        )

    name = Path(terminal).name.lower()

    if name in {"gnome-terminal", "ptyxis", "kgx"}:
        return [terminal, "--", *worker_argv]
    # xfce4-terminal's -e accepts one command string rather than argv. Use -x.
    if name == "xfce4-terminal":
        return [terminal, "--disable-server", "-x", *worker_argv]
    return [terminal, "-e", *worker_argv]


def _start_worker(command: Sequence[object], savePath=None, *, cwd=None, mode: str,
                  context: LaunchContext | None = None) -> ProcessRecord:
    """Start a Linux worker and register the actual tool PID in either mode.

    Emulator lifetime is presentation only. The private handshake carries argv
    and environment in memory, so secrets never become a generated script or
    appear in the emulator/worker command line.
    """
    import socket
    import struct
    import tempfile
    from .terminal_worker import TerminalTaskHandle, receive_message, send_message

    argv = _validate_command(command)
    working_directory = _working_directory(cwd)
    enforce(argv, working_directory, context.scope_file if context else None)
    task_id, stdout_path, stderr_path = _task_paths(argv, savePath)
    # Short unique path also works when NETSPION_RESULTS_DIR exceeds AF_UNIX's
    # path-length limit. TemporaryDirectory itself is private (0700).
    with tempfile.TemporaryDirectory(prefix="netspion-ipc-") as ipc_dir:
        socket_path = Path(ipc_dir) / "worker.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(socket_path))
            socket_path.chmod(0o600)
            server.listen(1)
            server.settimeout(10.0)
            worker_argv = [
                sys.executable, str(Path(__file__).with_name("terminal_worker.py").resolve()), str(socket_path)
            ]
            launcher = _terminal_command(worker_argv) if mode == "terminal" else worker_argv
            emulator = subprocess.Popen(
                launcher, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, **_popen_session_kwargs(),
            )
            registered_record = None
            committed = False
            try:
                connection, _ = server.accept()
                with connection:
                    connection.settimeout(10.0)
                    if hasattr(socket, "SO_PEERCRED"):
                        credentials = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
                        _, uid, _ = struct.unpack("3i", credentials)
                        if uid != os.geteuid():
                            raise PermissionError("Terminal worker belongs to another user")
                    send_message(connection, {
                        "argv": argv, "task_id": task_id, "stdout_path": str(stdout_path),
                        "stderr_path": str(stderr_path), "results_root": str(get_results_root().absolute()),
                        "cwd": working_directory or os.getcwd(), "env": dict(os.environ),
                        "mode": mode, "project": context.project if context else None,
                        "action": context.action if context else "",
                    })
                    response = receive_message(connection)
                    if not response.get("ok"):
                        if response.get("error") == "FileNotFoundError":
                            raise FileNotFoundError(f"Executable not found: {argv[0]}")
                        raise RuntimeError(f"Tool could not start ({response.get('error', 'worker failure')})")
                    record = _valid_record(response["record"], PROCESS_DIR / f"{task_id}.json")
                    if (record.task_id != task_id or record.mode != mode or not record.supervised
                            or record.command != redact_command(argv)
                            or record.project != (context.project if context else None)
                            or Path(record.stdout_path) != stdout_path or Path(record.stderr_path) != stderr_path):
                        raise ValueError("Terminal worker returned a different task")
                    record._process = TerminalTaskHandle(record.pid, record.process_start_marker, _metadata_path(record))
                    registered_record = record
                    # The worker kills the child unless it receives this commit.
                    send_message(connection, {"commit": True})
                    committed = True
                    PROCS[task_id] = record
                    print(f"Task: {task_id} || PID: {record.pid} || Command: {format_command(argv)} || STARTED")
                    print(f"Logs: {record.stdout_path} | {record.stderr_path}")
                    # Reap the presentation launcher without tying task status to it.
                    import threading
                    threading.Thread(target=emulator.wait, daemon=True).start()
                    threading.Thread(target=_watch_process, args=(record,), daemon=True,
                                     name=f"netspion-{record.task_id}").start()
                    return record
            except BaseException:
                # No worker can start later: the listener and private directory
                # disappear below. A connected worker aborts without a commit.
                if committed and registered_record is not None:
                    # Output/UI/thread creation can fail after commit. The
                    # worker owns the group; request its normal anchored stop
                    # and wait before reporting a failed launch.
                    registered_record._process.terminate()
                    try:
                        registered_record._process.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        registered_record._process.kill()
                        registered_record._process.wait(timeout=3.0)
                    PROCS.pop(task_id, None)
                if emulator.poll() is None:
                    emulator.terminate()
                try:
                    emulator.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    emulator.kill()
                    emulator.wait(timeout=2.0)
                raise


def newTerminal(command: Sequence[object], savePath=None, *, cwd=None,
                context: LaunchContext | None = None) -> ProcessRecord:
    """Run the actual command in a new interactive Kali/Linux terminal."""
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Terminal mode requires Kali/Linux; use exec_mode background on this platform")
    return _start_worker(command, savePath, cwd=cwd, mode="terminal", context=context or _CONTEXT)


def runBackground(command: Sequence[object], savePath=None, *, cwd=None,
                  context: LaunchContext | None = None) -> ProcessRecord:
    """Launch in the selected mode, for ``context`` or the current project."""
    context = context or _CONTEXT
    if _EXECUTION_MODE == "terminal":
        return newTerminal(command, savePath, cwd=cwd, context=context)
    return _start_background(command, savePath, cwd=cwd, context=context)


def _valid_record(data: dict, path: Path) -> ProcessRecord:
    if not isinstance(data, dict) or any(str(key).startswith("_") for key in data):
        raise ValueError("Invalid task metadata")
    record = ProcessRecord(**data)
    if not isinstance(record.task_id, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,160}", record.task_id):
        raise ValueError("Invalid task ID")
    if path.stem != record.task_id or type(record.pid) is not int or record.pid < (record.status == "running"):
        raise ValueError("Invalid task identity")  # PID 0: it finished on another computer
    if record.status not in {"running", "completed", "failed", "terminated", "unknown"}:
        raise ValueError("Invalid task status")
    if record.mode not in VALID_MODES or not isinstance(record.started_at, str):
        raise ValueError("Invalid task mode/timestamp")
    if record.returncode is not None and type(record.returncode) is not int:
        raise ValueError("Invalid task return code")
    if record.ended_at is not None and not isinstance(record.ended_at, str):
        raise ValueError("Invalid task end timestamp")
    if record.process_start_marker is not None and (
            not isinstance(record.process_start_marker, str) or not record.process_start_marker.isdecimal()):
        raise ValueError("Invalid task start marker")
    record.command = redact_command(_validate_command(record.command))
    for value, suffix in ((record.stdout_path, ".out.log"), (record.stderr_path, ".err.log")):
        log_path = contained_path(value, get_results_root())
        if log_path.name != record.task_id + suffix:
            raise ValueError("Unexpected task log filename")
    if not isinstance(record.supervised, bool):
        raise ValueError("Invalid supervisor marker")
    if record.project is not None and (
            not isinstance(record.project, str) or not _PROJECT_ID.fullmatch(record.project)):
        raise ValueError("Invalid task project")
    if not isinstance(record.action, str) or not re.fullmatch(r"[a-z0-9_.]{0,80}", record.action):
        raise ValueError("Invalid task action")
    if (record.supervised or record.mode == "terminal") and record.status == "running":
        from .terminal_worker import TerminalTaskHandle
        record._process = TerminalTaskHandle(record.pid, record.process_start_marker, path)
    return record


def portable_command(record: ProcessRecord) -> list[str]:
    """The command without the folder of its results, which only exists on the computer that ran it."""
    folder = str(Path(record.stdout_path).parent)
    return [part.replace(folder + "/", "").replace(folder + "\\", "") or part and "." for part in record.command]


def adopt(data: dict, project: str, folder: Path) -> ProcessRecord:
    """Register a finished task that comes from another computer, with its logs in ``folder``.

    It has no process here, so it never gets a PID that could be signalled. If
    its identity is already in use, the record returned has a new one.
    """
    for moment in (data.get("started_at"), data.get("ended_at")):
        datetime.fromisoformat(moment)
    task_id = data.get("task_id")
    while True:
        record = _valid_record({
            "task_id": task_id, "pid": 0, "project": project,
            **{key: data.get(key) for key in ("command", "mode", "started_at", "ended_at", "status", "returncode", "action")},
            "stdout_path": str(folder / f"{task_id}.out.log"), "stderr_path": str(folder / f"{task_id}.err.log"),
        }, PROCESS_DIR / f"{task_id}.json")
        content = json.dumps(record.public_dict(), indent=2)
        if len(content) > _MAX_METADATA:
            raise ValueError("Task metadata is too large")
        try:
            with private_open(_metadata_path(record)) as handle:
                handle.write(content)
            return record
        except FileExistsError:
            task_id = f"{task_id.rpartition('-')[0][:150] or 'task'}-{uuid.uuid4().hex[:8]}"


# Finished tasks no longer change, and the panel lists them every few seconds:
# metadata path -> (modification time, size, validated record).
_FINISHED: dict[Path, tuple[int, int, ProcessRecord]] = {}


def _load_registry() -> dict[str, ProcessRecord]:
    records = dict(PROCS)
    private_directory(get_results_root())
    contained_path(PROCESS_DIR, get_results_root())
    if not PROCESS_DIR.exists():
        return records
    private_directory(PROCESS_DIR)
    for path in PROCESS_DIR.glob("*.json"):
        try:
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_METADATA:
                continue
            modified, size, record = _FINISHED.get(path, (0, 0, None))
            if record is None or (modified, size) != (info.st_mtime_ns, info.st_size):
                record = _valid_record(json.loads(path.read_text(encoding="utf-8")), path)
                if record.status != "running":
                    _FINISHED[path] = (info.st_mtime_ns, info.st_size, record)
            records.setdefault(record.task_id, record)
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            continue
    return records


def list_processes() -> list[ProcessRecord]:
    records = [_refresh(record) for record in _load_registry().values()]
    return sorted(records, key=lambda record: record.started_at, reverse=True)


def forget_project(project: str) -> int:
    """Delete the records of a project's finished tasks, never those of a running one."""
    with _LIFECYCLE_LOCK:
        records = [record for record in list_processes() if record.project == project]
        if any(record.status == "running" for record in records):
            raise RuntimeError("the project has running tasks")
        for record in records:
            path = contained_path(_metadata_path(record), get_results_root())
            path.unlink(missing_ok=True)
            PROCS.pop(record.task_id, None)
            _FINISHED.pop(path, None)
        return len(records)


def showRunningProcs() -> None:
    records = list_processes()
    if not records:
        print(sf.warning("No tasks have been registered."))
        return
    for record in records:
        color = sf.success if record.status == "running" else (sf.fail if record.status == "failed" else sf.info)
        print(
            f"Task: {record.task_id} || PID: {record.pid or '-'} || Mode: {record.mode} || "
            f"Status: {color(record.status.upper())} || Command: {terminal_text(shlex.join(record.command))}"
        )


def _find_record(identifier: int | str) -> ProcessRecord | None:
    value = str(identifier).strip()
    for record in list_processes():
        if (record.pid and str(record.pid) == value) or record.task_id == value:
            return record
    return None


def _tail(path: str, lines: int = 100, follow: bool = False, record: ProcessRecord | None = None) -> None:
    log_path = contained_path(path, get_results_root())
    if not log_path.exists():
        print(sf.warning(f"Log file not created yet: {log_path}"))
        return
    with log_path.open("r", encoding="utf-8", errors="replace") as handle:
        # Bound memory even when a tool emits a single multi-gigabyte line.
        handle.seek(0, os.SEEK_END)
        size = handle.tell()
        handle.seek(max(0, size - 1024 * 1024))
        content = handle.read(1024 * 1024).splitlines(keepends=True)
        for line in content[-max(1, lines):]:
            print(line, end="")
        if not follow:
            return
        while True:
            line = handle.readline(65536)
            if line:
                print(line, end="")
                continue
            if record is not None and _refresh(record).status != "running":
                return
            time.sleep(0.25)


def showProcessData(identifier: int | str, follow: bool = False, lines: int = 100) -> None:
    record = _find_record(identifier)
    if not record:
        print(sf.fail(f"Process/task not found: {identifier}"))
        return
    try:
        _tail(record.stdout_path, lines=lines, follow=follow, record=record)
    except KeyboardInterrupt:
        print()


def showProcessErrors(identifier: int | str, follow: bool = False, lines: int = 100) -> None:
    record = _find_record(identifier)
    if not record:
        print(sf.fail(f"Process/task not found: {identifier}"))
        return
    try:
        _tail(record.stderr_path, lines=lines, follow=follow, record=record)
    except KeyboardInterrupt:
        print()


def endProcess(identifier: int | str, timeout: float = 5.0) -> bool:
    record = _find_record(identifier)
    if not record:
        print(sf.fail(f"Process/task not found: {identifier}"))
        return False
    _refresh(record)
    def is_owned_alive():
        if record.supervised or record.mode == "terminal":
            # Once the worker publishes its terminal status it has reaped the
            # anchored group; do not delay cancellation waiting only on a PID.
            if record._process is not None and record._process.poll() is not None:
                return False
            return _pid_matches(record.pid, record.process_start_marker)
        if record._process is not None:
            return record._process.poll() is None
        return _pid_matches(record.pid, record.process_start_marker)

    if record.status != "running" or not is_owned_alive():
        print(sf.warning(f"Task is not running: {record.task_id}"))
        return False
    try:
        if os.name == "nt":
            if record._process is not None:
                record._process.terminate()
            else:
                os.kill(record.pid, signal.SIGTERM)
        else:
            os.killpg(record.pid, signal.SIGTERM)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and is_owned_alive():
            time.sleep(0.1)
        if is_owned_alive():
            if os.name == "nt" and record._process is not None:
                record._process.kill()
            elif os.name != "nt":
                os.killpg(record.pid, signal.SIGKILL)
        if record._process is not None:
            record._process.wait(timeout=max(timeout, 1.0))
        record.status = "terminated"
        record.ended_at = _utc_now()
        record.returncode = record._process.poll() if record._process else None
        _close_handles(record)
        _write_metadata(record)
        print(sf.info(f"Stopped task {record.task_id} (PID {record.pid})."))
        return True
    except (ProcessLookupError, PermissionError, OSError, subprocess.TimeoutExpired) as exc:
        print(sf.fail(f"Could not stop task {record.task_id}: {exc}"))
        return False
    finally:
        _run_cleanup(record)


def normalCapture(command: Sequence[object], *, timeout: float | None = None) -> subprocess.CompletedProcess:
    """Run a non-interactive argv command and capture its output.

    Reserved for short local administration (ip, iptables) during a network
    transaction; it does not apply the engagement scope.
    """
    argv = _validate_command(command)
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)


def normalShell(command: Sequence[object], *, timeout: float | None = None) -> subprocess.CompletedProcess:
    """Run an argv command attached to the current terminal (despite the legacy name)."""
    argv = _validate_command(command)
    enforce(argv, None, _CONTEXT.scope_file if _CONTEXT else None)
    return subprocess.run(argv, text=True, timeout=timeout, check=False)


def progress(command: Sequence[object]) -> int:
    """Run a command without invoking a shell and return its exit code."""
    argv = _validate_command(command)
    enforce(argv, None, _CONTEXT.scope_file if _CONTEXT else None)
    process = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return process.wait()
