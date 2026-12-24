# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Internal Linux process supervisor for both background and terminal modes.

Only the private socket path appears in the terminal launcher command. Tool
arguments (including credentials) arrive over the socket and are never saved.
The child owns a separate process group. Its unreaped leader anchors group
identity until every owned descendant has been stopped and output drained.
Terminal mode keeps stdin interactive; background mode closes stdin.
"""

from __future__ import annotations

import json
from array import array
import os
from pathlib import Path
import re
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qsl, unquote, urlsplit

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from utils import run_task as rt
from utils.storage import contained_path, private_directory, private_open

_MAX_MESSAGE = 4 * 1024 * 1024
_DEFAULT_LOG_LIMIT = 64 * 1024 * 1024
_TRUNCATION_MARKER = b"\n[netspion] Output truncated at log byte limit.\n"
_REDACTION_MARKER = b"<redacted>"
_MIN_OUTPUT_SECRET_LENGTH = 4


def known_output_secrets(argv: list[str]) -> tuple[bytes, ...]:
    """Extract exact known secret values without changing the tool's argv.

    Tiny values are not global replacement patterns: e.g. a password of "a"
    would destroy almost all diagnostic output. Unknown/transformed secrets,
    short values and tool-native files remain outside this best-effort filter.
    """
    values: set[str] = set()

    def add(value: str) -> None:
        if len(value) >= _MIN_OUTPUT_SECRET_LENGTH and value != "<redacted>":
            values.add(value)

    def add_header_or_data(value: str) -> None:
        add(value)
        # Cover a tool echoing just a bearer token, cookie value, form field or
        # JSON string rather than the full sensitive argument.
        header = re.match(r"(?is)^\s*(?:authorization\s*:\s*)?(?:bearer|basic)\s+(.+?)\s*$", value)
        if header:
            add(header.group(1))
        for component in re.split(r"[;&]", value):
            if "=" in component:
                add(unquote(component.split("=", 1)[1].strip()))
        try:
            parsed = json.loads(value)
        except (TypeError, ValueError):
            return

        def collect(item) -> None:
            if isinstance(item, str):
                add(item)
            elif isinstance(item, dict):
                for nested in item.values():
                    collect(nested)
            elif isinstance(item, list):
                for nested in item:
                    collect(nested)

        collect(parsed)

    hide_next = False
    flags = rt.sensitive_flags(argv)
    for part in argv:
        if hide_next:
            add_header_or_data(part)
            hide_next = False
        lowered = part.lower()
        if lowered in flags:
            hide_next = True
        elif any(lowered.startswith(flag + "=") for flag in flags):
            add_header_or_data(part.split("=", 1)[1])
        for match in rt._NTLM_RE.finditer(part):
            add(match.group())
        if "://" in part:
            try:
                parsed_url = urlsplit(part)
                if parsed_url.password is not None:
                    add(parsed_url.password)
                    add(unquote(parsed_url.password))
                for key, value in parse_qsl(parsed_url.query, keep_blank_values=True):
                    if key.lower() in {"token", "password", "api_key", "api-key", "apikey", "access_token"}:
                        add(value)
            except ValueError:
                pass
        else:
            prefix, separator, _host = part.rpartition("@")
            if separator and ":" in prefix:
                add(prefix.split(":", 1)[1])
        if "/" in part and "%" in part:
            add(part.split("%", 1)[1])
        header = re.search(r"(?is)authorization[:=]\s*(.+)", part)
        if header:
            add_header_or_data(header.group(1))
    return tuple(sorted((value.encode("utf-8", errors="surrogateescape") for value in values), key=lambda value: (-len(value), value)))


class OutputRedactor:
    """Byte-stream literal redaction, including matches split across reads.

    Retain only a suffix that could still become a secret after the next read.
    Ordinary prompts pass through immediately rather than waiting for more
    output from a tool that is itself waiting for terminal input.
    Replacements are never rescanned and the original stream never reaches a
    log or terminal destination. Each output stream gets independent state.
    """

    def __init__(self, secrets: tuple[bytes, ...] = ()):
        patterns = sorted({value for value in secrets if len(value) >= _MIN_OUTPUT_SECRET_LENGTH}, key=lambda value: (-len(value), value))
        self._pattern = re.compile(b"|".join(re.escape(value) for value in patterns)) if patterns else None
        self._prefixes = []
        # KMP prefix states track possible cross-read matches in linear time per
        # pattern. Compact tables keep memory proportional to known argv data.
        for pattern in patterns:
            table = array("I", [0]) * len(pattern)
            position = 0
            for index in range(1, len(pattern)):
                while position and pattern[index] != pattern[position]:
                    position = table[position - 1]
                if pattern[index] == pattern[position]:
                    position += 1
                table[index] = position
            self._prefixes.append([pattern, table, 0])
        self._pending = b""

    def _advance(self, chunk: bytes) -> int:
        keep = 0
        for entry in self._prefixes:
            pattern, table, position = entry
            for value in chunk:
                while position and value != pattern[position]:
                    position = table[position - 1]
                if value == pattern[position]:
                    position += 1
                if position == len(pattern):
                    position = table[position - 1]
            entry[2] = position
            keep = max(keep, position)
        return keep

    def feed(self, chunk: bytes, *, final: bool = False) -> bytes:
        if self._pattern is None:
            return chunk
        self._pending += chunk
        keep = self._advance(chunk)
        cutoff = len(self._pending) if final else len(self._pending) - keep
        if cutoff == 0:
            return b""
        output = bytearray()
        consumed = 0
        for match in self._pattern.finditer(self._pending):
            if match.start() >= cutoff:
                break
            output.extend(self._pending[consumed:match.start()])
            output.extend(_REDACTION_MARKER)
            consumed = match.end()
        consumed_end = max(cutoff, consumed)
        output.extend(self._pending[consumed:consumed_end])
        self._pending = self._pending[consumed_end:]
        if consumed_end > cutoff:
            # A complete match consumed an overlapping pending prefix. Do not
            # carry a matching state that refers to already-redacted bytes.
            for entry in self._prefixes:
                entry[2] = 0
            self._advance(self._pending)
        return bytes(output)


def log_limit(environment: dict) -> int:
    try:
        limit = int(environment.get("NETSPION_LOG_LIMIT_BYTES", str(_DEFAULT_LOG_LIMIT)))
    except (TypeError, ValueError) as exc:
        raise ValueError("NETSPION_LOG_LIMIT_BYTES must be a positive integer") from exc
    if limit <= 0:
        raise ValueError("NETSPION_LOG_LIMIT_BYTES must be a positive integer")
    return limit


def send_message(connection: socket.socket, value: dict) -> None:
    payload = json.dumps(value, ensure_ascii=True).encode("utf-8")
    if len(payload) > _MAX_MESSAGE:
        raise ValueError("Terminal IPC message exceeds limit")
    connection.sendall(struct.pack("!I", len(payload)) + payload)


def receive_message(connection: socket.socket) -> dict:
    def read_exact(size: int) -> bytes:
        pieces = bytearray()
        while len(pieces) < size:
            part = connection.recv(size - len(pieces))
            if not part:
                raise ConnectionError("Terminal IPC closed during handshake")
            pieces.extend(part)
        return bytes(pieces)

    size = struct.unpack("!I", read_exact(4))[0]
    if size > _MAX_MESSAGE:
        raise ValueError("Terminal IPC message exceeds limit")
    value = json.loads(read_exact(size).decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Terminal IPC requires an object")
    return value


class TerminalTaskHandle:
    """Popen-compatible lifecycle view of a child owned by the terminal worker."""

    def __init__(self, pid: int, marker: str | None, metadata_path: Path):
        self.pid = pid
        self.marker = marker
        self.metadata_path = metadata_path
        self.returncode: int | None = None
        self._lost_at: float | None = None

    def poll(self) -> int | None:
        if self.returncode is not None:
            return self.returncode
        try:
            if self.metadata_path.stat().st_size <= 65536 and not self.metadata_path.is_symlink():
                data = json.loads(self.metadata_path.read_text(encoding="utf-8"))
                if data.get("pid") == self.pid and data.get("status") in {"completed", "failed", "terminated"}:
                    value = data.get("returncode")
                    if isinstance(value, int):
                        self.returncode = value
                        return value
        except (OSError, ValueError):
            pass
        if rt._pid_matches(self.pid, self.marker):
            self._lost_at = None
            return None
        # waitpid reaps the child just before the worker atomically publishes
        # its status. Give that publication time to arrive instead of racing it.
        if self._lost_at is None:
            self._lost_at = time.monotonic()
        if time.monotonic() - self._lost_at < 2.0:
            return None
        # A crash may prevent the worker from publishing a real exit status.
        # A synthetic nonzero status is explicitly failure, never success.
        self.returncode = 255
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        deadline = None if timeout is None else time.monotonic() + timeout
        while (result := self.poll()) is None:
            if deadline is not None and time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired("terminal task", timeout)
            time.sleep(0.05)
        return result

    def terminate(self) -> None:
        if rt._pid_matches(self.pid, self.marker):
            os.killpg(self.pid, signal.SIGTERM)

    def kill(self) -> None:
        if rt._pid_matches(self.pid, self.marker):
            os.killpg(self.pid, signal.SIGKILL)


def _tee(source, destination, log_handle, failures: list[str], limit: int = _DEFAULT_LOG_LIMIT,
         secrets: tuple[bytes, ...] = ()) -> None:
    display = destination is not None
    logging = True
    written = 0
    redactor = OutputRedactor(secrets)

    def emit(chunk: bytes) -> None:
        nonlocal logging, written, display
        if not chunk:
            return
        if logging:
            try:
                remaining = max(0, limit - written)
                kept = chunk[:remaining]
                log_handle.buffer.write(kept)
                written += len(kept)
                if len(chunk) > remaining:
                    log_handle.buffer.write(_TRUNCATION_MARKER)
                    logging = False
                log_handle.flush()
            except (OSError, ValueError) as exc:
                failures.append(type(exc).__name__)
                logging = False
        if display:
            try:
                stream = getattr(destination, "buffer", destination)
                stream.write(chunk)
                stream.flush()
            except (OSError, ValueError):
                display = False

    try:
        while chunk := source.read1(8192):
            emit(redactor.feed(chunk))
        emit(redactor.feed(b"", final=True))
    except (OSError, ValueError) as exc:
        failures.append(type(exc).__name__)
    finally:
        source.close()


def _enable_subreaper() -> None:
    """Adopt/reap task grandchildren instead of leaving their zombies to PID 1."""
    import ctypes
    library = ctypes.CDLL(None, use_errno=True)
    if library.prctl(36, 1, 0, 0, 0) != 0:  # PR_SET_CHILD_SUBREAPER
        error = ctypes.get_errno()
        raise OSError(error, "Could not enable Linux child supervision")


def _leader_exited(process: subprocess.Popen, *, block: bool = False) -> bool:
    """Observe child exit without reaping, preserving its PID/group identity."""
    flags = os.WEXITED | os.WNOWAIT | (0 if block else os.WNOHANG)
    return os.waitid(os.P_PID, process.pid, flags) is not None


def _signal_owned_group(process: subprocess.Popen, marker: str | None, signum: int) -> None:
    if not rt._pid_matches(process.pid, marker):
        raise ProcessLookupError("The task group no longer has its original leader")
    os.killpg(process.pid, signum)


def _stop_anchored_group(process: subprocess.Popen, marker: str | None) -> None:
    """Stop the whole group before anyone calls poll()/wait() on its leader.

    Even a leader that already exited remains a zombie held by this worker.
    Always escalate the group, including when descendants closed their pipes,
    rather than mistaking the leader's exit for completion of the task tree.
    """
    if process.returncode is not None:
        return
    _signal_owned_group(process, marker, signal.SIGTERM)
    time.sleep(0.25)
    _signal_owned_group(process, marker, signal.SIGKILL)
    _leader_exited(process, block=True)


def _reap_adopted_children(group: int) -> None:
    deadline = time.monotonic() + 2.0
    while True:
        try:
            pid, _ = os.waitpid(-group, os.WNOHANG)
        except ChildProcessError:
            return
        if pid:
            continue
        if time.monotonic() >= deadline:
            return
        time.sleep(0.02)


def run_worker(socket_path: str) -> int:
    """Connect once; abort the real child if registration/commit fails."""
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Process supervisor requires Linux")
    if rt._linux_start_marker(os.getpid()) is None:
        raise RuntimeError("Linux process supervision requires /proc identity markers")
    _enable_subreaper()
    path = Path(socket_path)
    private_directory(path.parent)
    process = None
    record = None
    threads = []
    foreground = None
    stdout_handle = stderr_handle = None
    marker = None
    stop_requested = threading.Event()

    def forward_signal(signum, _frame):
        # A handler must never poll()/wait() the leader: that could release the
        # PID before TERM-resistant descendants have received SIGKILL.
        if signum in (signal.SIGHUP, signal.SIGTERM):
            stop_requested.set()
        elif process is not None and marker is not None:
            try:
                _signal_owned_group(process, marker, signum)
            except ProcessLookupError:
                pass

    for signum in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(signum, forward_signal)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(10.0)
        connection.connect(str(path))
        try:
            payload = receive_message(connection)
            mode = payload.get("mode", "terminal")
            if mode not in rt.VALID_MODES:
                raise ValueError("Invalid execution mode")
            argv = rt._validate_command(payload["argv"])
            output_secrets = known_output_secrets(argv)
            limit = log_limit(payload["env"])
            rt.DEFAULT_RESULTS_ROOT = private_directory(payload["results_root"])
            rt.PROCESS_DIR = rt.DEFAULT_RESULTS_ROOT / "processes"
            stdout_path = contained_path(payload["stdout_path"], rt.DEFAULT_RESULTS_ROOT)
            stderr_path = contained_path(payload["stderr_path"], rt.DEFAULT_RESULTS_ROOT)
            task_id = payload["task_id"]
            # Validate the parent-provided identity before creating any files.
            import re
            if not re.fullmatch(r"[A-Za-z0-9_.-]{1,160}", task_id):
                raise ValueError("Invalid terminal task ID")
            if stdout_path.name != task_id + ".out.log" or stderr_path.name != task_id + ".err.log":
                raise ValueError("Unexpected terminal log filename")
            stdout_handle = private_open(stdout_path)
            stderr_handle = private_open(stderr_path)
            has_tty = mode == "terminal" and os.isatty(0)
            kwargs = {"preexec_fn": os.setpgrp} if has_tty else {"start_new_session": True}
            process = subprocess.Popen(
                argv, stdin=None if mode == "terminal" else subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                cwd=payload["cwd"], env=payload["env"], **kwargs,
            )
            marker = rt._linux_start_marker(process.pid)
            if marker is None:
                raise RuntimeError("Could not identify the child process")
            if has_tty:
                # The child has a group of its own but shares the controlling
                # terminal. Put it in foreground so terminal reads and Ctrl-C
                # reach the child rather than stopping it with SIGTTIN.
                signal.signal(signal.SIGTTOU, signal.SIG_IGN)
                foreground = os.tcgetpgrp(0)
                os.tcsetpgrp(0, process.pid)
                os.killpg(process.pid, signal.SIGCONT)
            record = rt._register_process(
                process, argv, mode, task_id, stdout_path, stderr_path,
                stdout_handle, stderr_handle, watch=False, supervised=True,
                project=payload.get("project"),
                action=payload.get("action", ""),
            )
            send_message(connection, {"ok": True, "record": record.public_dict()})
            if receive_message(connection) != {"commit": True}:
                raise ConnectionError("Terminal launch was not committed")
            connection.settimeout(None)
        except BaseException as exc:
            if process is not None:
                if marker is not None:
                    _stop_anchored_group(process, marker)
                else:
                    # Still a direct unreaped child; no authority for group
                    # signalling if /proc identity unexpectedly failed.
                    process.kill()
                process.wait(timeout=3.0)
                _reap_adopted_children(process.pid)
            if foreground is not None:
                try:
                    os.tcsetpgrp(0, foreground)
                except OSError:
                    pass
            try:
                send_message(connection, {"ok": False, "error": type(exc).__name__})
            except OSError:
                pass
            if stdout_handle is not None:
                stdout_handle.close()
            if stderr_handle is not None:
                stderr_handle.close()
            if record is not None:
                record.returncode = process.returncode
                record.status = "failed"
                record.ended_at = rt._utc_now()
                rt._write_metadata(record)
            raise

    try:
        capture_failures: list[str] = []
        for source, destination, handle in (
            (process.stdout, sys.stdout if mode == "terminal" else None, stdout_handle),
            (process.stderr, sys.stderr if mode == "terminal" else None, stderr_handle),
        ):
            thread = threading.Thread(target=_tee, args=(source, destination, handle, capture_failures, limit, output_secrets), daemon=True)
            thread.start()
            threads.append(thread)
        while not _leader_exited(process):
            if stop_requested.is_set():
                break
            time.sleep(0.05)
        _stop_anchored_group(process, marker)
        for thread in threads:
            thread.join(timeout=2.0)
        if any(thread.is_alive() for thread in threads):
            capture_failures.append("DetachedDescendantRetainedPipe")
        if capture_failures:
            print("[netspion] Output capture was incomplete; check storage and filesystem capacity.", file=sys.stderr)
        result = process.wait()
        _reap_adopted_children(process.pid)
        record.returncode = result
        record.status = "completed" if result == 0 else ("terminated" if result < 0 else "failed")
        record.ended_at = rt._utc_now()
        rt._write_metadata(record)
        if mode == "terminal":
            print(f"\n[netspion] Task {task_id} exited with code {result}")
        return result
    finally:
        if process.returncode is None:
            _stop_anchored_group(process, marker)
            process.wait(timeout=3.0)
            _reap_adopted_children(process.pid)
        if foreground is not None:
            try:
                os.tcsetpgrp(0, foreground)
            except OSError:
                pass
        # A descendant that deliberately detached with setsid can retain a pipe
        # outside this group's authority. Do not block forever closing a writer
        # while a daemon drain thread still uses it; process exit closes FDs.
        if not any(thread.is_alive() for thread in threads):
            stdout_handle.close()
            stderr_handle.close()


def main() -> int:
    if len(sys.argv) != 2:
        print("Internal Netspion supervisor: start tasks through the CLI.", file=sys.stderr)
        return 2
    try:
        return run_worker(sys.argv[1])
    except (OSError, ValueError, RuntimeError, ConnectionError):
        print("Netspion process launch failed; inspect the parent CLI configuration.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
