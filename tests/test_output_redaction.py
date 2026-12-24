# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Known argv secret filtering: byte boundaries, terminal display and logs."""

from __future__ import annotations

import contextlib
import io
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

from utils import run_task as rt
from utils.storage import private_open
from utils.terminal_worker import OutputRedactor, _tee, _TRUNCATION_MARKER, known_output_secrets


class ChunkSource:
    def __init__(self, chunks):
        self.chunks = iter(chunks)
        self.closed = False

    def read1(self, _size):
        return next(self.chunks, b"")

    def close(self):
        self.closed = True


class OutputRedactionTests(unittest.TestCase):
    def test_sensitive_values_and_embedded_credentials_are_collected_without_mutation(self):
        argv = ["tool", "-p", "fixture-password", "--api-key=fixture-api-key",
                "-H", "a" * 32 + ":" + "b" * 32,
                "https://user:fixture%20password@example.invalid/?token=fixture-token",
                "DOMAIN/user:fixture:password@lab.htb", "DOMAIN/user%fixture-smb-password",
                "--cookie", "sid=fixture-cookie; key=fixture-cookie-key",
                "--header", "Authorization: Bearer fixture-bearer-token",
                "--data", '{"password":"fixture-json-password","nested":["fixture-nested-secret"]}']
        original = list(argv)
        secrets = known_output_secrets(argv)
        for expected in ("fixture-password", "fixture-api-key", "a" * 32, "b" * 32,
                         "fixture%20password", "fixture password", "fixture-token", "fixture:password",
                         "fixture-smb-password", "fixture-cookie", "fixture-cookie-key", "fixture-bearer-token",
                         "fixture-json-password", "fixture-nested-secret"):
            with self.subTest(expected=expected):
                self.assertIn(expected.encode(), secrets)
        self.assertEqual(argv, original)

    def test_empty_and_tiny_values_are_not_global_replacement_patterns(self):
        secrets = known_output_secrets(["tool", "-p", "", "--cookie", "a=b; q=xy", "--token", "abc"])
        self.assertNotIn(b"", secrets)
        self.assertNotIn(b"b", secrets)
        self.assertNotIn(b"xy", secrets)
        self.assertNotIn(b"abc", secrets)
        self.assertEqual(OutputRedactor((b"", b"a", b"xy", b"abc")).feed(b"a normal abc diagnostic"), b"a normal abc diagnostic")

    def test_prompts_without_a_possible_secret_prefix_are_emitted_immediately(self):
        redactor = OutputRedactor((b"fixture-secret-value",))
        self.assertEqual(redactor.feed(b"Password: "), b"Password: ")
        self.assertEqual(redactor.feed(b"next prompt> "), b"next prompt> ")

    def test_all_chunk_sizes_match_literal_redaction_with_overlaps_and_utf8(self):
        secrets = (b"fixture-secret", b"fixture-secret-long", b"secret-long", "contrase\u00f1a-secreta".encode())
        raw = b"start fixture-secret-long / fixture-secret / secret-long / " + "contrase\u00f1a-secreta".encode() + b" end"
        expected = re.sub(b"|".join(re.escape(value) for value in sorted(secrets, key=len, reverse=True)), b"<redacted>", raw)
        for size in range(1, len(raw) + 1):
            with self.subTest(size=size):
                redactor = OutputRedactor(secrets)
                actual = b"".join(redactor.feed(raw[index:index + size]) for index in range(0, len(raw), size))
                actual += redactor.feed(b"", final=True)
                self.assertEqual(actual, expected)

    def test_prefix_at_eof_is_preserved_but_complete_secret_is_redacted(self):
        redactor = OutputRedactor((b"fixture-secret",))
        self.assertEqual(redactor.feed(b"fixture-"), b"")
        self.assertEqual(redactor.feed(b"", final=True), b"fixture-")
        redactor = OutputRedactor((b"fixture-secret",))
        self.assertEqual(redactor.feed(b"fixture-secret", final=True), b"<redacted>")

    def test_split_secret_is_filtered_before_log_cap_and_terminal_display(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "task.log"
            display = io.BytesIO()
            failures = []
            source = ChunkSource([b"prefix fix", b"ture-sec", b"ret suffix\n", b"x" * 8192])
            with private_open(target) as handle:
                _tee(source, display, handle, failures, limit=64, secrets=(b"fixture-secret",))
            content = target.read_bytes()
            self.assertNotIn(b"fixture-secret", content)
            self.assertNotIn(b"fixture-secret", display.getvalue())
            self.assertIn(b"prefix <redacted> suffix\n", content)
            self.assertIn(b"prefix <redacted> suffix\n", display.getvalue())
            self.assertEqual(content.count(_TRUNCATION_MARKER), 1)
            self.assertLessEqual(len(content), 64 + len(_TRUNCATION_MARKER))
            self.assertEqual(failures, [])
            self.assertTrue(source.closed)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux supervisor output capture")
class LinuxKnownSecretTests(unittest.TestCase):
    def test_stdout_and_stderr_filter_split_writes_but_tool_receives_original_secret(self):
        with tempfile.TemporaryDirectory(prefix="netspion-redaction-test-") as directory:
            root = Path(directory)
            with patch.object(rt, "DEFAULT_RESULTS_ROOT", root), patch.object(rt, "PROCESS_DIR", root / "processes"):
                source = ("import os,sys,time; value=sys.argv[-1].encode(); "
                          "os.write(1,b'prefix '+value[:4]); time.sleep(.04); os.write(1,value[4:]+b' suffix\\n'); "
                          "os.write(2,value[:7]); time.sleep(.04); os.write(2,value[7:]+b'\\n'); "
                          "sys.exit(0 if len(value)==23 else 8)")
                argv = [sys.executable, "-u", "-c", source, "--password", "fixture-secret-original"]
                original = list(argv)
                rt.set_execution_mode("background")
                with contextlib.redirect_stdout(io.StringIO()):
                    record = rt.runBackground(argv, root / "Category")
                try:
                    self.assertEqual(record._process.wait(timeout=8), 0)
                    self.assertEqual(Path(record.stdout_path).read_text(), "prefix <redacted> suffix\n")
                    self.assertEqual(Path(record.stderr_path).read_text(), "<redacted>\n")
                    self.assertNotIn("fixture-secret-original", rt._metadata_path(record).read_text())
                    self.assertEqual(argv, original)
                finally:
                    rt.PROCS.pop(record.task_id, None)


if __name__ == "__main__":
    unittest.main()
