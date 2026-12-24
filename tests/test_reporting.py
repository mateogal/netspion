# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Reporting tests use local fixture files and supervisor doubles."""

from __future__ import annotations

import csv
import io
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from Reporting import reporting


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.category = self.root / "Web"
        self.category.mkdir()
        self.record = {
            "task_id": "fixture-task", "pid": 123, "command": ["echo", "fixture"],
            "status": "completed", "returncode": 0, "started_at": "2026-01-01",
            "mode": "background",
            "stdout_path": str(self.category / "fixture-task.out.log"),
            "stderr_path": str(self.category / "fixture-task.err.log"),
        }

    def test_gather_uses_canonical_registry_for_category_logs(self):
        task = SimpleNamespace(public_dict=lambda: dict(self.record))
        with patch.object(reporting.rt, "get_results_root", return_value=self.root), patch.object(
            reporting.rt, "list_processes", return_value=[task]
        ) as registry:
            records = reporting._gather_process_logs(self.root)
        registry.assert_called_once_with()
        self.assertEqual(records[0]["task_id"], "fixture-task")

    def test_default_report_does_not_read_tool_secrets(self):
        Path(self.record["stdout_path"]).write_text("fixture-secret", encoding="utf-8")
        with patch.object(reporting, "_read_excerpt", side_effect=AssertionError("must not read")):
            result = reporting._build_markdown_report([self.record], "lab", "author", results_root=self.root)
        self.assertNotIn("fixture-secret", result)

    def test_report_escapes_metadata_and_output_breakout(self):
        payload = "```\n<img src=x onerror=alert(1)>\n````"
        Path(self.record["stdout_path"]).write_text(payload, encoding="utf-8")
        result = reporting._build_markdown_report(
            [self.record], "lab|\n# title", "<script>bad</script>",
            include_output=True, results_root=self.root,
        )
        self.assertIn("`````text", result)
        self.assertIn("&lt;img", result)
        self.assertNotIn("<script>", result)
        self.assertIn(r"lab\| \# title", result)

    def test_excerpt_rejects_external_file_and_wrong_name(self):
        external = self.root.parent / "not-a-netspion-log"
        altered = dict(self.record, stdout_path=str(external))
        self.assertEqual(reporting._read_excerpt(altered, "stdout", self.root), "")
        wrong = self.category / "other.out.log"
        wrong.write_text("must not copy", encoding="utf-8")
        altered["stdout_path"] = str(wrong)
        self.assertEqual(reporting._read_excerpt(altered, "stdout", self.root), "")

    def test_excerpt_rejects_symlink(self):
        original = self.category / "original.log"
        original.write_text("secret", encoding="utf-8")
        try:
            Path(self.record["stdout_path"]).symlink_to(original)
        except OSError:
            self.skipTest("symlink creation unavailable")
        self.assertEqual(reporting._read_excerpt(self.record, "stdout", self.root), "")

    def test_excerpt_is_bounded(self):
        Path(self.record["stdout_path"]).write_bytes(b"x" * (reporting.MAX_EXCERPT_BYTES * 4))
        result = reporting._read_excerpt(self.record, "stdout", self.root)
        self.assertEqual(result, "x" * reporting.MAX_EXCERPT_BYTES + "\n... (truncated)")

    def test_fence_accounts_for_removed_control_bytes(self):
        result = reporting._literal("```\x00`\n<img>")
        self.assertTrue(result.startswith("`````text\n"))

    @unittest.skipUnless(hasattr(os, "mkfifo"), "FIFO requires POSIX")
    def test_excerpt_rejects_fifo_without_blocking(self):
        os.mkfifo(self.record["stdout_path"])
        self.assertEqual(reporting._read_excerpt(self.record, "stdout", self.root), "")

    def test_csv_quoting_and_formula_prevention(self):
        record = dict(self.record, task_id="=1+1", started_at='a,b"c', status=" @SUM(1)")
        rows = list(csv.reader(io.StringIO(reporting._build_csv([record]))))
        self.assertEqual(rows[1][0], "'=1+1")
        self.assertEqual(rows[1][2], "' @SUM(1)")
        self.assertEqual(rows[1][4], 'a,b"c')

    def test_export_is_private_and_never_overwrites(self):
        path = self.category / "report.md"
        reporting._write_export(path, "fixture")
        self.assertEqual(path.read_text(encoding="utf-8"), "fixture")
        with self.assertRaises(FileExistsError):
            reporting._write_export(path, "replacement")
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_argv_secret_is_redacted_from_exports(self):
        record = dict(self.record, command=["tool", "--password", "fixture-secret"])
        result = reporting._build_markdown_report([record], "lab", "author", results_root=self.root)
        self.assertNotIn("fixture-secret", result)
        self.assertNotIn("fixture-secret", reporting._build_csv([record]))


if __name__ == "__main__":
    unittest.main()
