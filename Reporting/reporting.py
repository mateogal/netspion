"""Reports from the canonical task registry, with optional bounded log excerpts."""

from __future__ import annotations

import csv
import html
import io
import os
import platform
import re
import shlex
import stat
from datetime import datetime
from pathlib import Path
from typing import Any

import cmd2
from cmd2 import with_default_category

import utils.run_task as rt
import utils.string_format as sf
from utils.base_shell import BaseShell

MAX_EXCERPT_BYTES = 16 * 1024
_TASK_ID = re.compile(r"[A-Za-z0-9_.-]+\Z")
_MARKDOWN = re.compile(r"([\\`*_{}\[\]()#+.!|>~-])")


def _gather_process_logs(results_root: Path) -> list[dict[str, Any]]:
    """Use supervisor records, never parse unrelated tool-generated JSON files."""
    if results_root.resolve() != rt.get_results_root().resolve():
        raise ValueError("reports must use the configured Netspion results root")
    records = []
    for record in rt.list_processes():
        data = record.public_dict()
        data["command"] = rt.redact_command(data["command"])
        records.append(data)
    return records


def _text(value: object) -> str:
    """Escape untrusted metadata for plain Markdown text and table cells."""
    value = " ".join(str(value).splitlines())
    value = "".join(c for c in value if c >= " " or c == "\t")
    return _MARKDOWN.sub(r"\\\1", html.escape(value, quote=True))


def _read_excerpt(record: dict[str, Any], stream: str, results_root: Path) -> str:
    """Read only a task-owned regular log under the trusted root, at bounded cost."""
    task_id = str(record.get("task_id", ""))
    if not _TASK_ID.fullmatch(task_id) or task_id in (".", ".."):
        return ""
    raw_path = record.get(f"{stream}_path")
    if not isinstance(raw_path, str) or not raw_path:
        return ""
    suffix = "out" if stream == "stdout" else "err"
    path = Path(raw_path)
    if path.name != f"{task_id}.{suffix}.log":
        return ""
    try:
        root = results_root.absolute()
        candidate = path.absolute()
        candidate.relative_to(root)
        for component in (candidate, *candidate.parents):
            if component.is_symlink() or (
                hasattr(component, "is_junction") and component.is_junction()
            ):
                return ""
        candidate.resolve(strict=True).relative_to(root.resolve(strict=True))
        if not stat.S_ISREG(candidate.lstat().st_mode):
            return ""
        descriptor = os.open(
            candidate, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        )
        with os.fdopen(descriptor, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                return ""
            content = handle.read(MAX_EXCERPT_BYTES + 1)
    except (OSError, ValueError, RuntimeError):
        return ""
    truncated = len(content) > MAX_EXCERPT_BYTES
    excerpt = content[:MAX_EXCERPT_BYTES].decode("utf-8", errors="replace").strip()
    if truncated:
        excerpt += "\n... (truncated)"
    return excerpt


def _literal(content: str) -> str:
    """Use a fence longer than any output fence, and neutralize raw HTML."""
    content = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", content)
    content = "".join(c for c in content if c >= " " or c in "\n\r\t")
    content = html.escape(content, quote=False)
    fence = "`" * max(3, 1 + max((len(m) for m in re.findall(r"`+", content)), default=0))
    return f"{fence}text\n{content}\n{fence}"


def _build_markdown_report(
    records: list[dict[str, Any]],
    target: str,
    author: str,
    *,
    include_output: bool = False,
    results_root: Path | None = None,
) -> str:
    root = results_root if results_root is not None else rt.get_results_root()
    lines = [
        "# Netspion Security Assessment Report", "",
        f"**Target:** {_text(target)}",
        f"**Author:** {_text(author)}",
        f"**Generated:** {datetime.now().isoformat(timespec='seconds')}",
        f"**Platform:** {_text(platform.system() + ' ' + platform.release())}", "",
        "## Task Summary", "",
        "| Task ID | Command | Status | Return Code |",
        "|---------|---------|--------|-------------|",
    ]
    for record in records:
        command = rt.format_command(record.get("command", []))
        lines.append(
            f"| {_text(record.get('task_id', '?'))} | {_text(command)} | "
            f"{_text(record.get('status', 'unknown'))} | {_text(record.get('returncode'))} |"
        )
    lines.extend(["", "## Detailed Results", ""])
    for record in records:
        lines.extend([
            f"### Task: {_text(record.get('task_id', '?'))}", "",
            f"- **Command:** {_text(rt.format_command(record.get('command', [])))}",
            f"- **Status:** {_text(record.get('status', 'unknown'))}",
            f"- **Mode:** {_text(record.get('mode', '?'))}",
            f"- **PID:** {_text(record.get('pid', '?'))}", "",
        ])
        if include_output:
            for stream in ("stdout", "stderr"):
                content = _read_excerpt(record, stream, root)
                if content:
                    lines.extend([f"**{stream}:**", "", _literal(content), ""])
    if not include_output:
        lines.extend([
            "Raw tool output is omitted. Use generate_report --include-output to include bounded excerpts.", "",
        ])
    lines.append("*Report generated by Netspion*")
    return "\n".join(lines) + "\n"


def _csv_cell(value: object) -> str:
    text = "" if value is None else str(value)
    if text.lstrip().startswith(("=", "+", "-", "@")) or text.startswith(("\t", "\r", "\n")):
        text = "'" + text
    return text


def _build_csv(records: list[dict[str, Any]]) -> str:
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(["task_id", "pid", "status", "returncode", "started_at", "command"])
    for record in records:
        values = [record.get(key) for key in ("task_id", "pid", "status", "returncode", "started_at")]
        values.append(rt.format_command(record.get("command", [])))
        writer.writerow([_csv_cell(value) for value in values])
    return output.getvalue()


def _write_export(path: Path, content: str) -> None:
    """Create a private, new export without overwriting an existing file."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8", newline="") as handle:
        handle.write(content)


@with_default_category("Main commands")
class ReportingShell(BaseShell):
    def __init__(self):
        super().__init__("Reporting", "Report Generation")
        self.target = "undefined"
        self.author = "analyst"
        self.add_settable(cmd2.Settable("target", str, "Target name for report", self))
        self.add_settable(cmd2.Settable("author", str, "Author name for report", self))
        self.do_help("-v")

    def do_generate_report(self, arg):
        "Generate Markdown: generate_report [--include-output] (output may contain tool secrets)"
        try:
            options = shlex.split(str(arg))
            if options not in ([], ["--include-output"]):
                raise ValueError("Usage: generate_report [--include-output]")
            records = _gather_process_logs(rt.get_results_root())
            if not records:
                self.poutput(sf.warning("No task records found. Run some tools first."))
                return
            markdown = _build_markdown_report(records, self.target, self.author, include_output=bool(options))
            out = Path(self.resultsPath) / f"report_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}.md"
            _write_export(out, markdown)
        except (OSError, ValueError) as exc:
            self.perror(f"Could not generate report: {exc}")
            return
        self.poutput(sf.success(f"Report saved: {out}"))

    def do_list_logs(self, arg):
        "List the latest 50 tasks from the supervisor registry"
        for record in _gather_process_logs(rt.get_results_root())[:50]:
            self.poutput(
                f"  {record.get('task_id', '?'):50s} {record.get('status', '?'):12s} {record.get('pid', '?'):>6}"
            )

    def do_export_csv(self, arg):
        "Export task metadata as CSV"
        try:
            records = _gather_process_logs(rt.get_results_root())
            if not records:
                self.poutput(sf.warning("No task records found."))
                return
            out = Path(self.resultsPath) / f"tasks_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}.csv"
            _write_export(out, _build_csv(records))
        except (OSError, ValueError) as exc:
            self.perror(f"Could not export CSV: {exc}")
            return
        self.poutput(sf.success(f"CSV exported: {out}"))


def main():
    ReportingShell().cmdloop()
