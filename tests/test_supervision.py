# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Linux process-tree regressions using harmless Python children only."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from utils import run_task as rt
from utils.terminal_worker import _TRUNCATION_MARKER, _tee, log_limit
from utils.storage import private_open


class LogCapTests(unittest.TestCase):
    def test_tee_caps_file_while_draining_and_displaying(self):
        data = b"x" * 8192
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "task.out.log"
            display = io.BytesIO()
            failures = []
            with private_open(target) as handle:
                source = io.BytesIO(data)
                _tee(source, display, handle, failures, limit=1024)
            content = target.read_bytes()
            self.assertEqual(content, b"x" * 1024 + _TRUNCATION_MARKER)
            self.assertEqual(display.getvalue(), data)
            self.assertEqual(failures, [])

    def test_log_limit_rejects_nonpositive_or_malformed_values(self):
        for value in ("0", "-1", "invalid"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                log_limit({"NETSPION_LOG_LIMIT_BYTES": value})
        self.assertEqual(log_limit({"NETSPION_LOG_LIMIT_BYTES": "1024"}), 1024)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux worker/group supervision")
class LinuxSupervisorTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="netspion-supervision-test-")
        self.root = Path(self.temporary.name)
        self.patches = [patch.object(rt, "DEFAULT_RESULTS_ROOT", self.root),
                        patch.object(rt, "PROCESS_DIR", self.root / "processes")]
        for item in self.patches:
            item.start()
        rt.PROCS.clear()
        rt.set_execution_mode("background")

    def tearDown(self):
        for record in list(rt.PROCS.values()):
            if record._process is not None and record._process.poll() is None:
                with contextlib.redirect_stdout(io.StringIO()):
                    rt.endProcess(record.task_id, timeout=0.2)
        rt.PROCS.clear()
        for item in reversed(self.patches):
            item.stop()
        self.temporary.cleanup()

    def start(self, source):
        with contextlib.redirect_stdout(io.StringIO()):
            return rt.runBackground([sys.executable, "-u", "-c", source], self.root / "Category")

    def await_file(self, path):
        deadline = time.monotonic() + 5
        while not path.exists():
            if time.monotonic() >= deadline:
                self.fail("Fixture child did not start")
            time.sleep(0.02)
        return int(path.read_text())

    def tree_source(self, ready, *, parent_wait):
        child = ("import os,signal,time; from pathlib import Path; "
                 "signal.signal(signal.SIGTERM,signal.SIG_IGN); "
                 f"Path({str(ready)!r}).write_text(str(os.getpid())); "
                 "os.close(1); os.close(2); time.sleep(30)")
        return ("import subprocess,sys,time; from pathlib import Path; "
                f"subprocess.Popen([sys.executable,'-c',{child!r}]); "
                f"ready=Path({str(ready)!r}); "
                "\nwhile not ready.exists(): time.sleep(.01)\n"
                f"time.sleep({30 if parent_wait else .05})")

    def assert_pid_gone(self, pid):
        deadline = time.monotonic() + 3
        while Path(f"/proc/{pid}").exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertFalse(Path(f"/proc/{pid}").exists(), f"Fixture child {pid} survived its task")

    def test_normal_exit_kills_and_reaps_term_resistant_closed_pipe_child(self):
        ready = self.root / "normal.ready"
        record = self.start(self.tree_source(ready, parent_wait=False))
        child_pid = self.await_file(ready)
        self.assertTrue(record.supervised)
        self.assertEqual(record._process.wait(timeout=8), 0)
        self.assert_pid_gone(child_pid)
        rt.PROCS.clear()
        loaded = rt.list_processes()[0]
        self.assertEqual((loaded.status, loaded.returncode), ("completed", 0))

    def test_end_process_kills_term_resistant_child_after_leader_exits(self):
        ready = self.root / "stop.ready"
        record = self.start(self.tree_source(ready, parent_wait=True))
        child_pid = self.await_file(ready)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(rt.endProcess(record.task_id, timeout=0.1))
        self.assert_pid_gone(child_pid)
        self.assertFalse(rt._pid_matches(record.pid, record.process_start_marker))

    def test_running_background_task_restores_and_stops_after_registry_reset(self):
        record = self.start("import time; time.sleep(30)")
        rt.PROCS.clear()
        restored = rt.list_processes()[0]
        self.assertTrue(restored.supervised)
        self.assertIsNotNone(restored._process)
        self.assertEqual(restored.status, "running")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(rt.endProcess(restored.task_id, timeout=.1))
        persisted = json.loads(rt._metadata_path(restored).read_text())
        self.assertEqual(persisted["status"], "terminated")
        self.assertIsInstance(persisted["returncode"], int)

    def test_parent_output_failure_after_commit_stops_launched_tool(self):
        with patch("builtins.print", side_effect=OSError("fixture closed stdout")):
            with self.assertRaises(OSError):
                rt.runBackground([sys.executable, "-c", "import time; time.sleep(30)"], self.root / "Category")
        records = rt.list_processes()
        self.assertEqual(len(records), 1)
        self.assertNotEqual(records[0].status, "running")
        self.assertFalse(rt._pid_matches(records[0].pid, records[0].process_start_marker))

    def test_window_close_does_not_reap_anchor_before_descendant_kill(self):
        ready = self.root / "window.ready"
        workers = []
        real_popen = subprocess.Popen

        def track(*args, **kwargs):
            process = real_popen(*args, **kwargs)
            workers.append(process)
            return process

        with patch.object(rt, "_terminal_command", side_effect=lambda worker: worker), \
             patch.object(rt.subprocess, "Popen", side_effect=track), \
             contextlib.redirect_stdout(io.StringIO()):
            record = rt.newTerminal([sys.executable, "-u", "-c", self.tree_source(ready, parent_wait=True)], self.root / "Category")
        child_pid = self.await_file(ready)
        os.kill(workers[0].pid, signal.SIGHUP)
        self.assertLess(record._process.wait(timeout=8), 0)
        self.assert_pid_gone(child_pid)

    def test_exit_code_persists_after_launching_cli_exits(self):
        source = ("import sys; from utils import run_task as rt; "
                  "rt.runBackground([sys.executable,'-c','import time,sys; time.sleep(.2); sys.exit(9)'])")
        env = dict(os.environ, NETSPION_RESULTS_DIR=str(self.root))
        subprocess.run([sys.executable, "-c", source], env=env, capture_output=True, check=True, timeout=5)
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            records = rt.list_processes()
            if records and records[0].status != "running":
                break
            time.sleep(0.05)
        self.assertEqual((records[0].status, records[0].returncode), ("failed", 9))

    def test_completion_callback_runs_after_group_cleanup(self):
        ready = self.root / "callback.ready"
        record = self.start(self.tree_source(ready, parent_wait=False))
        child_pid = self.await_file(ready)
        called = threading.Event()
        children_at_cleanup = []

        def cleanup():
            children_at_cleanup.append(Path(f"/proc/{child_pid}").exists())
            called.set()

        rt.register_cleanup(record.task_id, cleanup)
        self.assertTrue(called.wait(timeout=8))
        self.assertEqual(children_at_cleanup, [False])

    def test_output_cap_keeps_task_running_and_marks_both_logs(self):
        with patch.dict(os.environ, {"NETSPION_LOG_LIMIT_BYTES": "1024"}):
            record = self.start("import sys; sys.stdout.write('x'*8192); sys.stderr.write('y'*8192)")
        self.assertEqual(record._process.wait(timeout=8), 0)
        for path in (record.stdout_path, record.stderr_path):
            content = Path(path).read_bytes()
            self.assertLessEqual(len(content), 1024 + len(_TRUNCATION_MARKER))
            self.assertEqual(content.count(_TRUNCATION_MARKER), 1)

    def test_abort_handshake_cleans_group_when_leader_already_exited(self):
        import socket
        from utils.terminal_worker import receive_message, send_message
        ready = self.root / "abort-tree.ready"
        socket_path = self.root / "worker.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(socket_path))
            server.listen(1)
            server.settimeout(5)
            worker = subprocess.Popen([sys.executable, str(Path(rt.__file__).with_name("terminal_worker.py")), str(socket_path)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                connection, _ = server.accept()
                with connection:
                    connection.settimeout(5)
                    send_message(connection, {"argv": [sys.executable, "-u", "-c", self.tree_source(ready, parent_wait=False)],
                                             "task_id": "abort-tree-fixture", "stdout_path": str(self.root / "abort-tree-fixture.out.log"),
                                             "stderr_path": str(self.root / "abort-tree-fixture.err.log"), "results_root": str(self.root),
                                             "cwd": os.getcwd(), "env": dict(os.environ), "mode": "background"})
                    response = receive_message(connection)
                    self.assertTrue(response["ok"])
                    child_pid = self.await_file(ready)
                    time.sleep(.15)  # leader exits before parent commits
                self.assertNotEqual(worker.wait(timeout=5), 0)
                self.assert_pid_gone(child_pid)
            finally:
                if worker.poll() is None:
                    worker.kill()
                    worker.wait(timeout=2)


if __name__ == "__main__":
    unittest.main()
