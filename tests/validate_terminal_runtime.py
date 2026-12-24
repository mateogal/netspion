# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Optional visible-terminal gate using only harmless Python processes.

python tests/validate_terminal_runtime.py --terminal /path/to/xterm
This intentionally opens two short-lived terminal windows; it is not part of
unittest discovery or headless CI.
"""

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from utils import run_task as rt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--terminal", required=True)
    options = parser.parse_args()
    if not sys.platform.startswith("linux"):
        parser.error("This visible-terminal gate requires Linux")
    os.environ["NETSPION_TERMINAL"] = options.terminal
    with tempfile.TemporaryDirectory(prefix="netspion-visible-terminal-") as folder:
        rt.DEFAULT_RESULTS_ROOT = Path(folder)
        rt.PROCESS_DIR = Path(folder) / "processes"
        source = ("import os,sys,time,json; "
                  "print(json.dumps({'pid':os.getpid(),'stdin_tty':os.isatty(0)}),flush=True); "
                  "print('harmless stderr fixture',file=sys.stderr,flush=True); "
                  "time.sleep(1); sys.exit(7)")
        record = rt.newTerminal([sys.executable, "-u", "-c", source], Path(folder) / "Category")
        try:
            if record._process.wait(timeout=15) != 7:
                raise AssertionError("Actual child exit code was not preserved")
            output = json.loads(Path(record.stdout_path).read_text(encoding="utf-8").strip())
            if output != {"pid": record.pid, "stdin_tty": True}:
                raise AssertionError("Terminal stdin/PID does not match the registered child")
            if "harmless stderr fixture" not in Path(record.stderr_path).read_text(encoding="utf-8"):
                raise AssertionError("Missing stderr capture")
            rt._refresh(record)
            assert record.status == "failed" and record.returncode == 7
        finally:
            if record._process.poll() is None:
                rt.endProcess(record.task_id, timeout=0.2)
        second = rt.newTerminal([sys.executable, "-c", "import time; time.sleep(30)"], Path(folder) / "Category")
        if not rt.endProcess(second.task_id, timeout=0.2):
            raise AssertionError("Could not stop actual terminal child")
        if rt._pid_matches(second.pid, second.process_start_marker):
            raise AssertionError("Child survived cancellation")
        rt.PROCS.clear()
    print("Visible terminal stdin, PID, stdout/stderr, exit code and cancellation passed.")


if __name__ == "__main__":
    main()
