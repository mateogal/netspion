# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""The whole suite on this computer, before publishing: python tests/check.py [--wsl kali-linux]

It uses a clean copy of what is committed or staged (git add), so a file that was
left out is noticed, and gives each test file its own process. With --wsl it also
runs in that Linux at the same time, with the Python that install.sh prepared there.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(command: list[str], **options) -> subprocess.CompletedProcess:
    return subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace", **options)


def check(tree: Path) -> bool:
    """Compile everything and run each test file, telling what failed."""
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as results:
        def test(name: str) -> tuple[str, subprocess.CompletedProcess]:
            environment = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONIOENCODING": "utf-8",
                           "NETSPION_RESULTS_DIR": str(Path(results, name))}
            # The compiled files are not wanted, only the check of the syntax: they go to the temporary folder.
            what = ["-X", f"pycache_prefix={results}", "-m", "compileall", "-q", "."] if name == "compileall" else ["-m", "unittest", f"tests.{name}"]
            return name, run([sys.executable, *what], cwd=tree, env=environment)

        with ThreadPoolExecutor(min(6, os.cpu_count() or 1)) as pool:
            done = list(pool.map(test, ["compileall", *sorted(path.stem for path in (tree / "tests").glob("test_*.py"))]))
    failed = [(name, result.stdout) for name, result in done if result.returncode]
    for name, output in failed:
        print(f"\n===== {name}\n{output[-4000:]}")
    skipped = sum("skipped=" in result.stdout for _, result in done)
    print(f"{sys.platform}, Python {sys.version.split()[0]}: {len(done) - len(failed)} of {len(done)} OK"
          + (f", {skipped} with skipped tests" if skipped else "") + (f". FAILED: {', '.join(name for name, _ in failed)}" if failed else ""))
    return not failed


def main() -> int:
    parser = argparse.ArgumentParser(description="Run every test on this computer")
    parser.add_argument("--wsl", metavar="DISTRIBUTION", help="run it also in this Linux inside Windows")
    parser.add_argument("--tree", type=Path, help=argparse.SUPPRESS)  # already a clean copy: how --wsl calls itself
    options = parser.parse_args()
    if options.tree:
        return not check(options.tree.resolve())
    if left := run(["git", "status", "--porcelain"], cwd=ROOT).stdout.splitlines():
        if left := [line[3:] for line in left if line[1] != " "]:
            print("Not staged, so not checked:", ", ".join(left))
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as copy:
        subprocess.run(["git", "checkout-index", "--all", f"--prefix={Path(copy).as_posix()}/"], cwd=ROOT, check=True)
        linux = options.wsl and subprocess.Popen(
            ["wsl.exe", "-d", options.wsl, "--cd", copy, "--", "~/.local/share/netspion/venv/bin/python", "tests/check.py", "--tree", "."],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace")
        passed = check(Path(copy))
        if linux:
            print(linux.communicate()[0].strip())
            passed = passed and linux.returncode == 0
    return not passed


if __name__ == "__main__":
    sys.exit(main())
