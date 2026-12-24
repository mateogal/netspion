# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Innocuous process-lifecycle regression tests; no Kali tools required."""

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

from utils import run_task as rt
from utils.storage import atomic_write, contained_path, private_directory, private_open


class ProcessTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()
        self.patches = [patch.object(rt, "DEFAULT_RESULTS_ROOT", self.root),
                        patch.object(rt, "PROCESS_DIR", self.root / "processes")]
        for item in self.patches:
            item.start()
        rt.PROCS.clear()
        rt.set_execution_mode("background")

    def tearDown(self):
        for record in list(rt.PROCS.values()):
            if record._process is not None and record._process.poll() is None:
                rt.endProcess(record.task_id, timeout=0.1)
        rt.PROCS.clear()
        for item in reversed(self.patches):
            item.stop()
        self.temporary.cleanup()

    def start(self, source, category="Test"):
        with contextlib.redirect_stdout(io.StringIO()):
            return rt.runBackground([sys.executable, "-u", "-c", source], self.root / category)

    def finish(self, record):
        record._process.wait(timeout=10)
        return rt._refresh(record)

    def test_stdout_stderr_exit_and_central_metadata(self):
        record = self.start("import sys; print('hello'); print('oops',file=sys.stderr); sys.exit(3)")
        self.assertEqual(self.finish(record).status, "failed")
        self.assertEqual(record.returncode, 3)
        self.assertEqual(Path(record.stdout_path).parent, self.root / "Test")
        self.assertIn("hello", Path(record.stdout_path).read_text())
        self.assertIn("oops", Path(record.stderr_path).read_text())
        self.assertTrue((self.root / "processes" / (record.task_id + ".json")).exists())
        rt.PROCS.clear()
        self.assertEqual([r.task_id for r in rt.list_processes()], [record.task_id])

    def test_completed_success_and_follow_exits(self):
        record = self.start("print('done')")
        self.finish(record)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            rt.showProcessData(record.task_id, follow=True)
        self.assertIn("done", output.getvalue())
        self.assertEqual(record.status, "completed")

    def test_explicit_working_directory_is_separate_from_log_directory(self):
        working = self.root / "Working"
        working.mkdir()
        with contextlib.redirect_stdout(io.StringIO()):
            record = rt.runBackground([sys.executable, "-c", "import os; print(os.getcwd())"], self.root / "Logs", cwd=working)
        self.finish(record)
        self.assertEqual(Path(Path(record.stdout_path).read_text().strip()), working)
        self.assertEqual(Path(record.stdout_path).parent, self.root / "Logs")

    def test_invalid_working_directory_does_not_launch(self):
        with patch.object(rt.subprocess, "Popen") as popen:
            with self.assertRaisesRegex(ValueError, "Working directory"):
                rt.runBackground([sys.executable, "-c", "pass"], cwd=self.root / "missing")
            popen.assert_not_called()

    def test_failed_registration_stops_its_own_child(self):
        created = []
        real_popen = rt.subprocess.Popen

        def track(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            created.append(process)
            return process

        failure_boundary = "_valid_record" if sys.platform.startswith("linux") else "_write_metadata"
        with patch.object(rt.subprocess, "Popen", side_effect=track), \
             patch.object(rt, failure_boundary, side_effect=OSError("fixture storage failure")):
            with self.assertRaises(OSError):
                self.start("import time; time.sleep(30)")
        self.assertEqual(len(created), 1)
        self.assertIsNotNone(created[0].poll())
        self.assertEqual(rt.PROCS, {})

    def test_stop_only_registered_child(self):
        record = self.start("import time; time.sleep(60)")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(rt.endProcess(record.task_id, timeout=0.2))
        self.assertIsNotNone(record._process.poll())
        self.assertEqual(record.status, "terminated")
        self.assertEqual(os.getpid(), os.getpid())  # test runner survived

    def test_pid_reuse_does_not_lose_history(self):
        record = self.start("pass")
        self.finish(record)
        data = record.public_dict()
        data["task_id"] = "another-task-same-pid"
        for name, suffix in (("stdout_path", ".out.log"), ("stderr_path", ".err.log")):
            data[name] = str(self.root / "Test" / (data["task_id"] + suffix))
        atomic_write(self.root / "processes" / (data["task_id"] + ".json"), json.dumps(data))
        rt.PROCS.clear()
        self.assertEqual(len(rt.list_processes()), 2)

    def test_restored_without_marker_is_not_success_and_cannot_signal(self):
        record = self.start("pass")
        self.finish(record)
        record.status = "running"
        record.process_start_marker = None
        record._process = None
        record.supervised = False  # Simulate a legacy record without identity.
        rt._write_metadata(record)
        rt.PROCS.clear()
        with patch.object(rt.os, "kill") as kill, patch.object(rt.os, "killpg", create=True) as killpg:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertFalse(rt.endProcess(record.task_id))
            kill.assert_not_called()
            killpg.assert_not_called()
        self.assertEqual(rt.list_processes()[0].status, "unknown")

    def test_completion_cleanup_runs_once_even_if_metadata_write_fails(self):
        record = self.start("pass")
        self.finish(record)
        record.status = "running"
        record._process = Mock()
        record._process.poll.return_value = None
        callback = Mock()
        rt.register_cleanup(record.task_id, callback)
        record._process.poll.return_value = 0
        with patch.object(rt, "_write_metadata", side_effect=OSError("fixture disk full")):
            with self.assertRaises(OSError):
                rt._refresh(record)
            rt._refresh(record)
        callback.assert_called_once_with()

    def test_stop_cleanup_runs_even_if_metadata_write_fails(self):
        record = self.start("import time; time.sleep(30)")
        callback = Mock()
        rt.register_cleanup(record.task_id, callback)
        with patch.object(rt, "_find_record", return_value=record), \
             patch.object(rt, "_write_metadata", side_effect=OSError("fixture disk full")), \
             contextlib.redirect_stdout(io.StringIO()):
            rt.endProcess(record.task_id, timeout=0.1)
        callback.assert_called_once_with()
        self.assertIsNotNone(record._process.poll())

    def test_invalid_nested_argv_rejected(self):
        for value in ("echo unsafe", [], ["echo", ["bad"]], ["echo", None], ["echo", "\x00"]):
            with self.subTest(value=value), self.assertRaises((TypeError, ValueError)):
                rt._validate_command(value)

    def test_forged_outside_log_is_ignored(self):
        record = self.start("pass")
        self.finish(record)
        data = record.public_dict()
        data["stdout_path"] = str(self.root.parent / "private-secret")
        atomic_write(rt._metadata_path(record), json.dumps(data))
        rt.PROCS.clear()
        self.assertEqual(rt.list_processes(), [])

    def test_tail_memory_is_bounded(self):
        target = self.root / "large.out.log"
        with private_open(target) as handle:
            for _ in range(200):
                handle.write("x" * 8192 + "\n")
            handle.write("last line\n")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            rt._tail(str(target), lines=1)
        self.assertEqual(output.getvalue(), "last line\n")

    @unittest.skipIf(os.name == "nt", "POSIX ownership/modes")
    def test_files_private_even_with_permissive_umask(self):
        previous = os.umask(0)
        try:
            record = self.start("pass")
            self.finish(record)
            for path in (Path(record.stdout_path), Path(record.stderr_path), rt._metadata_path(record)):
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        finally:
            os.umask(previous)


class RedactionTests(unittest.TestCase):
    def test_secret_flags_and_embedded_credentials(self):
        commands = [
            ["tool", "-p", "fixture-secret"], ["tool", "--api-key=fixture-secret"],
            ["tool", "-H", "fixture-secret"], ["tool", "--pw-nt-hash", "fixture-secret"],
            ["tool", "--cookie", "fixture-secret"], ["tool", "--data", "fixture-secret"],
            ["tool", "https://user:fixture-secret@example.invalid/"],
            ["tool", "https://example.invalid/?token=fixture-secret"],
            ["tool", "DOMAIN/user%fixture-secret"],
        ]
        for argv in commands:
            original = list(argv)
            with self.subTest(argv=argv):
                self.assertNotIn("fixture-secret", rt.format_command(argv))
                self.assertEqual(argv, original)

    def test_ntlm_pattern(self):
        self.assertNotIn("a" * 32, rt.format_command(["tool", "DOMAIN/user%:" + "a" * 32]))


class StorageTests(unittest.TestCase):
    def test_outside_path_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaises(ValueError):
                contained_path(root / ".." / "escape", root)

    @unittest.skipIf(os.name == "nt", "Creating symlinks requires extra privileges on Windows")
    def test_directory_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "real").mkdir()
            (root / "link").symlink_to(root / "real", target_is_directory=True)
            with self.assertRaises(ValueError):
                private_directory(root / "link")

    @unittest.skipIf(os.name == "nt", "POSIX directory permissions")
    def test_writable_ancestor_rejected_without_modifying_it(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            parent = root / "shared"
            parent.mkdir(mode=0o777)
            parent.chmod(0o777)
            with self.assertRaises(PermissionError):
                private_directory(parent / "results")
            self.assertEqual(parent.stat().st_mode & 0o777, 0o777)
            self.assertFalse((parent / "results").exists())


class AtomicWriteTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "only Windows refuses to replace an open file")
    def test_write_waits_for_a_reader_to_finish(self):
        import threading
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory).resolve() / "record.json"
            atomic_write(path, "old")
            reader = path.open(encoding="utf-8")
            timer = threading.Timer(0.2, reader.close)
            timer.start()
            atomic_write(path, "new")
            timer.join()
            self.assertEqual(path.read_text(encoding="utf-8"), "new")


if __name__ == "__main__":
    unittest.main()
