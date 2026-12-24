# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""SQLMap compatibility menu using Netspion's managed process boundary."""

from __future__ import annotations

import platform
import shlex
from pathlib import Path
from typing import Callable, Sequence
from urllib.parse import urlsplit

from utils import run_task as rt
from utils.storage import contained_path, private_directory


def output_location(save_path: str | Path | None = None) -> Path:
    root = private_directory(rt.get_results_root())
    directory = contained_path(save_path or root / "WebHacking" / "SQLMap-Auto", root)
    return private_directory(directory)


def run_check(
    scan_type: str,
    url: str,
    file_path: str,
    command: str | Sequence[str],
    *,
    save_path: str | Path | None = None,
    runner: Callable | None = None,
) -> rt.ProcessRecord | None:
    """Launch a managed URL, proxy-log (f), or raw-request (r) SQLMap task."""
    try:
        command_list = shlex.split(command) if isinstance(command, str) else list(command)
        if any(not isinstance(part, str) for part in command_list):
            raise ValueError("SQLMap arguments must be a flat list of strings")
        kind = scan_type.lower()
        if kind == "u":
            parsed = urlsplit(url)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise ValueError("Set a valid http:// or https:// target URL first")
            source = ["-u", url]
        elif kind in {"f", "r"}:
            source_file = Path(file_path).expanduser()
            if not source_file.is_file():
                raise ValueError("Set an existing proxy-log or raw-request file first")
            source = ["-l" if kind == "f" else "-r", str(source_file)]
        else:
            raise ValueError("Set URL or File scan first (u/f)")
        interactive = "--sql-shell" in command_list or "--os-shell" in command_list
        if interactive and rt.get_execution_mode() != "terminal":
            raise ValueError("Interactive SQL shell requires exec_mode terminal")
        directory = output_location(save_path)
        batch_options = [] if interactive else ["--batch"]
        argv = ["sqlmap", *source, "--risk", "3", *batch_options, "--random-agent",
                *command_list, "--output-dir=" + str(directory)]
        return (runner or rt.runBackground)(argv, str(directory))
    except (OSError, ValueError, RuntimeError) as exc:
        if isinstance(exc, OSError):
            print(f"Could not start SQLMap ({type(exc).__name__}); check the binary and results directory")
        else:
            print(str(exc))
        return None


def run_custom_command(command: str) -> rt.ProcessRecord | None:
    """Parse operator-entered argv; shell metacharacters remain literal data."""
    try:
        argv = shlex.split(command)
        if not argv:
            raise ValueError("Enter an executable and its arguments")
        return rt.runBackground(argv, str(output_location()))
    except (OSError, RuntimeError) as exc:
        print(f"Could not start command ({type(exc).__name__}); check the executable and execution mode")
    except rt.ScopeError as exc:
        print(str(exc))
    except ValueError:
        print("Invalid command: enter an executable and balanced quoted arguments")
    return None


def interactive_sqlmap() -> None:
    print(f"Running on: {platform.system()} {platform.release()}")
    scan_type = url = file_path = ""
    while True:
        print(f"ALL RESULTS WILL BE STORED IN {output_location()}")
        operation = input("""
[1] Set URL scan or File scan
[2] SQLi retrieve DBMS current user
[3] SQLi enum DBMS users passwords hashes
[4] SQLi list databases
[5] SQLi list tables
[6] SQLi list columns
[7] SQLi dump database info
[8] SQLi prompt for interactive SQL shell (terminal mode)
[9] Custom command (argv, no shell expansion)
[10] Set execution mode (background/terminal)
[0] Exit
Select operation: """)
        try:
            operation = int(operation)
        except ValueError:
            print("Invalid option")
            continue
        if operation == 0:
            break
        if operation == 1:
            scan_type = input("URL or File [u/f]: ").strip().lower()
            if scan_type == "f":
                file_path = input("Proxy log file location: ").strip()
            elif scan_type == "u":
                url = input("URL: ").strip()
            else:
                print("Wrong type")
        elif operation in {2, 3, 4, 5, 6, 8}:
            options = {2: "--current-user", 3: "--passwords", 4: "--dbs",
                       5: "--tables", 6: "--columns", 8: "--sql-shell"}
            run_check(scan_type, url, file_path, [options[operation]])
        elif operation == 7:
            database = input("Database name: ").strip()
            if database:
                run_check(scan_type, url, file_path, ["-D", database, "--dump-all"])
            else:
                print("Database name is required")
        elif operation == 9:
            run_custom_command(input("Command argv: ").strip())
        elif operation == 10:
            try:
                selected = rt.set_execution_mode(input("Execution mode [background/terminal]: "))
                print(f"Execution mode: {selected}")
            except ValueError as exc:
                print(str(exc))
        else:
            print("Invalid option")
        input("\nPress Enter to continue ")


if __name__ == "__main__":
    interactive_sqlmap()
