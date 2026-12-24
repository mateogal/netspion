"""Bounded, path-checked reading of task logs for reports and the dashboard."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path
from typing import Any, BinaryIO

MAX_LINE = 2000  # characters kept of one line
MAX_SCAN = 32 * 1024 * 1024  # bytes read looking for a line range
_TASK_ID = re.compile(r"[A-Za-z0-9_.-]+\Z")
# CSI sequences, OSC sequences (window titles, links) and two-byte escapes.
_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)?|[@-Z\\^_])")


def open_log(record: dict[str, Any], stream: str, results_root: Path) -> BinaryIO | None:
    """Open a task's own regular log file inside the results root, or None."""
    task_id = str(record.get("task_id", ""))
    if not _TASK_ID.fullmatch(task_id) or task_id in (".", ".."):
        return None
    raw_path = record.get(f"{stream}_path")
    if not isinstance(raw_path, str) or not raw_path:
        return None
    path = Path(raw_path)
    if path.name != f"{task_id}.{'out' if stream == 'stdout' else 'err'}.log":
        return None
    try:
        root, candidate = results_root.absolute(), path.absolute()
        candidate.relative_to(root)
        for component in (candidate, *candidate.parents):
            if component.is_symlink() or (hasattr(component, "is_junction") and component.is_junction()):
                return None
        candidate.resolve(strict=True).relative_to(root.resolve(strict=True))
        if not stat.S_ISREG(candidate.lstat().st_mode):
            return None
        descriptor = os.open(
            candidate, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0))
        handle = os.fdopen(descriptor, "rb")
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            handle.close()
            return None
        return handle
    except (OSError, ValueError, RuntimeError):
        return None


# Erasing the whole line restarts it, like a carriage return.
_ERASE = re.compile(r"\x1b\[2K")
# ffuf prints results right after its progress counter when it has no terminal.
_FFUF_PROGRESS = re.compile(r"^(?::: Progress: \[\d+/\d+\] :: Job \[\d+/\d+\] ::.*?:: Errors: \d+ ::)+(?=.)")


def clean(line: str) -> str:
    """Text as a terminal would leave it: no escapes, last state of progress lines."""
    line = _ANSI.sub("", _ERASE.sub("\r", line)).rstrip("\r\n").rsplit("\r", 1)[-1]
    line = "".join(c for c in line if c == "\t" or (c >= " " and c != "\x7f"))
    line = _FFUF_PROGRESS.sub("", line)
    return line if len(line) <= MAX_LINE else line[:MAX_LINE] + " […]"


def read_lines(record: dict[str, Any], stream: str, first: int, last: int,
               results_root: Path) -> tuple[list[str], bool] | None:
    """Return lines ``first``..``last`` (from 1) and whether more follow.

    None means the log is missing or is not a file this task owns.
    """
    handle = open_log(record, stream, results_root)
    if handle is None:
        return None
    lines, number, scanned = [], 0, 0
    with handle:
        while scanned < MAX_SCAN:
            raw = handle.readline(MAX_SCAN - scanned)
            if not raw:
                return lines, False
            scanned += len(raw)
            number += 1
            if number > last:
                return lines, True
            if number >= first:
                lines.append(clean(raw.decode("utf-8", errors="replace")))
    return lines, True
