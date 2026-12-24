# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Terminal IPC tests; production child/group integration runs on Linux only."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from utils import run_task as rt
from utils.storage import atomic_write
from utils.terminal_worker import TerminalTaskHandle, receive_message, send_message


class TerminalProtocolTests(unittest.TestCase):
    def test_length_framing_roundtrip_preserves_argv(self):
        left, right = socket.socketpair()
        with left, right:
            expected = {"argv": ["tool", "a b", "quote';$(literal)", "--password", "fixture-secret"]}
            send_message(left, expected)
            self.assertEqual(receive_message(right), expected)

    def test_truncated_and_oversized_messages_fail(self):
        left, right = socket.socketpair()
        with left, right:
            left.sendall(struct.pack("!I", 5) + b"{")
            left.shutdown(socket.SHUT_WR)
            with self.assertRaises(ConnectionError):
                receive_message(right)
        left, right = socket.socketpair()
        with left, right:
            left.sendall(struct.pack("!I", 8 * 1024 * 1024))
            with self.assertRaises(ValueError):
                receive_message(right)

    def test_handle_uses_tool_exit_code_and_waits_for_publication(self):
        with tempfile.TemporaryDirectory() as directory:
            metadata = Path(directory) / "task.json"
            handle = TerminalTaskHandle(12345, "identity", metadata)
            with mock.patch.object(rt, "_pid_matches", return_value=False):
                self.assertIsNone(handle.poll())
                atomic_write(metadata, json.dumps({"pid": 12345, "status": "failed", "returncode": 17}))
                self.assertEqual(handle.poll(), 17)

    def test_handle_rejects_other_pid_and_does_not_invent_success(self):
        with tempfile.TemporaryDirectory() as directory:
            metadata = Path(directory) / "task.json"
            atomic_write(metadata, json.dumps({"pid": 999, "status": "completed", "returncode": 0}))
            handle = TerminalTaskHandle(12345, "identity", metadata)
            with mock.patch.object(rt, "_pid_matches", return_value=False):
                self.assertIsNone(handle.poll())
                handle._lost_at = time.monotonic() - 3
                self.assertEqual(handle.poll(), 255)

    def test_no_bash_or_tool_secrets_in_emulator_command(self):
        worker = [sys.executable, "/repo/utils/terminal_worker.py", "/tmp/private/worker.sock"]
        with mock.patch.object(rt.sys, "platform", "linux"), mock.patch.dict(os.environ, {"NETSPION_TERMINAL": "gnome-terminal"}), mock.patch.object(rt.shutil, "which", side_effect=lambda x: x):
            self.assertEqual(rt._terminal_command(worker), ["gnome-terminal", "--", *worker])

    def test_windows_terminal_mode_is_actionable(self):
        with mock.patch.object(rt.sys, "platform", "win32"):
            with self.assertRaisesRegex(RuntimeError, "exec_mode background"):
                rt.newTerminal([sys.executable, "-c", "print('unused')"])

    def test_worker_handshake_timeout_leaves_no_registered_task(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake_server = mock.MagicMock()
            fake_server.__enter__.return_value = fake_server
            fake_server.bind.side_effect = lambda address: Path(address).touch()
            fake_server.accept.side_effect = TimeoutError("fixture timeout")
            emulator = mock.MagicMock()
            emulator.poll.return_value = None
            with mock.patch.object(rt, "DEFAULT_RESULTS_ROOT", root), mock.patch.object(rt, "PROCESS_DIR", root / "processes"), mock.patch.object(rt.sys, "platform", "linux"), mock.patch("socket.AF_UNIX", 1, create=True), mock.patch("socket.socket", return_value=fake_server), mock.patch.object(rt, "_terminal_command", return_value=["fixture-emulator"]), mock.patch.object(rt.subprocess, "Popen", return_value=emulator):
                before = set(rt.PROCS)
                with self.assertRaises(TimeoutError):
                    rt.newTerminal([sys.executable, "-c", "print('unused')"])
                self.assertEqual(set(rt.PROCS), before)
                emulator.terminate.assert_called_once()
                emulator.wait.assert_called_once_with(timeout=2.0)


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux child process groups and Unix terminal worker")
class TerminalWorkerIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="netspion-terminal-test-")
        self.root = Path(self.directory.name)
        self.patches = [mock.patch.object(rt, "DEFAULT_RESULTS_ROOT", self.root), mock.patch.object(rt, "PROCESS_DIR", self.root / "processes")]
        for patch in self.patches:
            patch.start()
        rt.PROCS.clear()

    def tearDown(self):
        for record in list(rt.PROCS.values()):
            if record._process and record._process.poll() is None:
                record._process.kill()
                record._process.wait(timeout=3)
        rt.PROCS.clear()
        for patch in reversed(self.patches):
            patch.stop()
        self.directory.cleanup()

    def start(self, code):
        # The fake emulator detaches the worker and exits immediately, modelling
        # a real client/server emulator. Actual command supervision must survive.
        launcher = "import subprocess,sys; subprocess.Popen(sys.argv[1:],start_new_session=True)"
        with mock.patch.object(rt, "_terminal_command", side_effect=lambda worker: [sys.executable, "-c", launcher, *worker]):
            return rt.newTerminal([sys.executable, "-c", code], self.root / "Category")

    def test_detached_emulator_retains_real_pid_logs_and_exit_code(self):
        record = self.start("import os,sys,time; print(os.getpid(),flush=True); print('err',file=sys.stderr,flush=True); time.sleep(.2); sys.exit(7)")
        self.assertEqual(record._process.wait(timeout=5), 7)
        record = rt.list_processes()[0]
        self.assertEqual(record.returncode, 7)
        self.assertEqual(record.status, "failed")
        self.assertEqual(Path(record.stdout_path).read_text().strip(), str(record.pid))
        self.assertEqual(Path(record.stderr_path).read_text().strip(), "err")
        rt.PROCS.clear()
        self.assertEqual(rt.list_processes()[0].returncode, 7)

    def test_end_process_stops_tool_not_only_launcher(self):
        record = self.start("import time; time.sleep(30)")
        self.assertTrue(rt.endProcess(record.task_id, timeout=1))
        self.assertFalse(rt._pid_matches(record.pid, record.process_start_marker))

    def test_missing_tool_reports_launch_failure(self):
        with mock.patch.object(rt, "_terminal_command", side_effect=lambda worker: worker):
            with self.assertRaisesRegex(FileNotFoundError, "Executable not found"):
                with mock.patch.object(rt, "enforce"):  # scope is tested separately
                    rt.newTerminal(["netspion-nonexistent-fixture-executable"], self.root / "Category")

    def test_worker_aborts_child_if_parent_does_not_commit(self):
        socket_path = self.root / "worker.sock"
        worker_path = Path(rt.__file__).with_name("terminal_worker.py")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(str(socket_path))
            server.listen(1)
            server.settimeout(5)
            worker = subprocess.Popen([sys.executable, str(worker_path), str(socket_path)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                connection, _ = server.accept()
                with connection:
                    connection.settimeout(5)
                    send_message(connection, {"argv": [sys.executable, "-c", "import time; time.sleep(30)"], "task_id": "abort-fixture", "stdout_path": str(self.root / "abort-fixture.out.log"), "stderr_path": str(self.root / "abort-fixture.err.log"), "results_root": str(self.root), "cwd": os.getcwd(), "env": dict(os.environ)})
                    response = receive_message(connection)
                    self.assertTrue(response["ok"])
                    child = response["record"]
                    # Closing the connection before commit must stop that child.
                self.assertNotEqual(worker.wait(timeout=5), 0)
                self.assertFalse(rt._pid_matches(child["pid"], child["process_start_marker"]))
            finally:
                if worker.poll() is None:
                    worker.kill()
                    worker.wait(timeout=2)


if __name__ == "__main__":
    unittest.main()
