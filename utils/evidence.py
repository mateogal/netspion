# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Bounded, path-checked reading of task logs for reports and the dashboard."""

from __future__ import annotations

import os
import re
import stat
from functools import lru_cache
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


# Written by --stats-every: progress for the panel, noise in a report.
_NMAP_STATS = re.compile(r"Stats: \d+:\d\d:\d\d elapsed; |[\w /-]+ Timing: About \d+\.\d+% done")


def clean(line: str) -> str:
    """Text as a terminal would leave it: no escapes, last state of progress lines."""
    line = _ANSI.sub("", _ERASE.sub("\r", line)).rstrip("\r\n").rsplit("\r", 1)[-1]
    line = "".join(c for c in line if c == "\t" or (c >= " " and c != "\x7f"))
    line = _FFUF_PROGRESS.sub("", line)
    return line if len(line) <= MAX_LINE else line[:MAX_LINE] + " […]"


# How tools report their own progress. Nmap counts each stage separately.
_PROGRESS = re.compile(r"About (?P<percent>\d+(?:\.\d+)?)% done"
                       r"|Progress: \[?(?P<done>\d+)(?: / |/)(?P<total>\d+)")
_TAIL = 8192


def progress(record: dict[str, Any], results_root: Path) -> dict[str, Any]:
    """Last line a running task printed and the percentage it reported, if any."""
    percent, last = None, ""
    for stream in ("stderr", "stdout"):  # stdout wins when both have text
        handle = open_log(record, stream, results_root)
        if handle is None:
            continue
        with handle:
            size = handle.seek(0, os.SEEK_END)
            handle.seek(max(0, size - _TAIL))
            text = _ANSI.sub("", handle.read(_TAIL).decode("utf-8", errors="replace"))
        for match in _PROGRESS.finditer(text):
            if match["percent"]:
                percent = float(match["percent"])
            elif int(match["total"]):
                percent = 100 * int(match["done"]) / int(match["total"])
        lines = [line for line in map(clean, text.replace("\r", "\n").split("\n")) if line.strip()]
        last = lines[-1].strip()[:200] if lines else last
    return {"percent": None if percent is None else round(min(percent, 100.0), 1), "line": last}


def read_lines(record: dict[str, Any], stream: str, first: int, last: int,
               results_root: Path) -> tuple[list[str], bool] | None:
    """Return lines ``first``..``last`` (from 1) and whether more follow.

    Nmap's progress reports are skipped and do not count as lines.
    None means the log is missing or is not a file this task owns.
    """
    def text(raw: bytes) -> str:
        return clean(raw.decode("utf-8", errors="replace"))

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
            # Most lines of a long log are only counted, and cleaning them is slow.
            if (b"Stats: " in raw or b"Timing: About " in raw) and _NMAP_STATS.match(text(raw)):
                continue
            number += 1
            if number > last:
                return lines, True
            if number >= first:
                lines.append(text(raw))
    return lines, True


@lru_cache(maxsize=2048)
def _has_text(task_id: str, path: str, stream: str, first: int, last: int, results_root: Path, _version: tuple) -> bool:
    read = read_lines({"task_id": task_id, f"{stream}_path": path}, stream, first, last, results_root)
    return read is not None and any(line.strip() for line in read[0])


def has_text(record: dict[str, Any], stream: str, first: int, last: int, results_root: Path) -> bool:
    """Whether those lines show anything.

    The panel asks every few seconds, so the answer is kept until the log changes.
    """
    path = str(record.get(f"{stream}_path"))
    try:
        info = os.stat(path)
    except OSError:
        return False
    return _has_text(str(record.get("task_id")), path, stream, first, last, results_root, (info.st_mtime_ns, info.st_size))
