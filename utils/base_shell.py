# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Base shell class to eliminate boilerplate duplication across sub-menus."""

from __future__ import annotations

import os
import platform
from pathlib import Path

import cmd2
from cmd2 import Settable

from services.base import ServiceModule, ToolInputError
from utils import projects
from utils import run_task as rt
from utils import string_format as sf
from utils.logger import get_logger, setup_logger
from utils.utils_shell import UtilsCommandSet
from utils.storage import private_directory


_BUILTIN_REMOVE = (
    "debug",
    "allow_style",
    "always_show_hint",
    "echo",
    "feedback_to_output",
    "max_completion_items",
    "quiet",
    "timing",
)


class BaseShell(cmd2.Cmd):
    """Shared base for all Netspion sub-shells.

    Subclasses set ``category`` and ``sub_dir`` in ``__init__``, then call
    ``super().__init__()``. Adapters over the service layer also set
    ``service_module`` and launch tools with :meth:`run_action`.
    """

    service_module: ServiceModule | None = None
    _category = "Main"
    _results_dir: Path | None = None  # explicit overrides of the computed paths
    _results_path: str | None = None

    def __init__(
        self,
        category: str,
        description: str = "",
        auto_load_commands: bool = False,
    ):
        super().__init__(auto_load_commands=auto_load_commands)
        self._category = category
        self._description = description or category
        self.results_root = rt.get_results_root()

        private_directory(self.results_root)

        # ── logging ───────────────────────────────────────────────────
        setup_logger(self.results_root)
        self._log = get_logger()

        # ── prompt / intro ────────────────────────────────────────────
        self.prompt = sf.success(f"(netspion {category}): ")
        self.intro = sf.text(
            f"Netspion {description or category}. "
            "Type help or ? to list commands.\n"
        )

        # Every parameter the service actions read can be set; adapters replace
        # the ones they want with their own default or completion.
        for spec in self.service_module.params if self.service_module else ():
            self.set_str(spec.name, "", spec.label)

        # ── common settables ──────────────────────────────────────────
        self.default_category = "cmd2 Built-in Commands"
        for key in _BUILTIN_REMOVE:
            try:
                self.remove_settable(key)
            except Exception:
                pass

        # ── utilities command set ─────────────────────────────────────
        self.register_command_set(UtilsCommandSet())

        # ── banner ────────────────────────────────────────────────────
        self.poutput(
            sf.info("RUNNING ON: ")
            + sf.success(platform.system() + " " + platform.release())
        )
        self.poutput(
            sf.info("ALL RESULTS WILL BE STORED IN: ") + sf.success(self.resultsPath)
        )

    @property
    def results_dir(self) -> Path:
        """This category's folder, inside the active project if there is one."""
        if self._results_dir is not None:
            return self._results_dir
        safe = "".join(c if c.isalnum() or c in "-_" else "_" for c in self._category)
        context = rt.get_launch_context()
        if context is not None:
            return projects.results_directory(context.project, safe)
        return private_directory(rt.get_results_root() / safe)

    @results_dir.setter
    def results_dir(self, value: Path) -> None:
        self._results_dir = value

    @property
    def resultsPath(self) -> str:
        """``results_dir`` with a trailing separator, for adapters that concatenate."""
        return self._results_path if self._results_path is not None else str(self.results_dir) + os.sep

    @resultsPath.setter
    def resultsPath(self, value: str) -> None:
        self._results_path = value

    def set_str(self, name: str, default: str = "", help_text: str = "") -> None:
        self.add_settable(Settable(name, str, help_text or name, self))
        setattr(self, name, default)

    def set_path(self, name: str, default: str = "", help_text: str = "") -> None:
        self.add_settable(
            Settable(name, str, help_text or name, self, completer=cmd2.Cmd.path_complete)
        )
        setattr(self, name, default)

    def set_int(self, name: str, default: str = "", help_text: str = "") -> None:
        self.add_settable(Settable(name, str, help_text or name, self))
        setattr(self, name, default)

    def run_action(self, action_name: str, **extra) -> list[rt.ProcessRecord]:
        """Plan a service action from this shell's settings and launch it.

        Settings are matched to the module's declared parameters by name;
        ``extra`` supplies values that are not settings (prompts, arguments).
        Returns the tasks that actually started, empty on invalid input.
        """
        module = self.service_module
        params = {spec.name: getattr(self, spec.name, "") for spec in module.params}
        params.update(extra)
        try:
            commands = module.actions[action_name].plan(params, self.results_dir)
        except ToolInputError as exc:
            print(sf.fail(str(exc)))
            return []
        records = []
        for command in commands:
            args = [command.argv] if command.save_path is None else [command.argv, command.save_path]
            kwargs = {} if command.cwd is None else {"cwd": command.cwd}
            record = self.run(*args, **kwargs)
            if record is not None:
                records.append(record)
        return records

    def run(self, command: list[str], save_path: str | None = None, *,
            cwd: str | os.PathLike | None = None) -> rt.ProcessRecord | None:
        try:
            command = rt._validate_command(command)
        except (TypeError, ValueError):
            self.perror("Expected a non-empty flat argv list without NUL bytes.")
            return None
        self._log.info("Running: %s", rt.format_command(command))
        try:
            return rt.runBackground(command, save_path or self.results_dir, cwd=cwd)
        except rt.ScopeError as exc:
            self._log.warning("%s", exc)
            print(sf.fail(f"{exc}. Use 'scope' to review it."))
        except FileNotFoundError:
            self.perror(f"Executable not found: {command[0]}. Install it on Kali or check PATH.")
        except RuntimeError:
            self.perror("Terminal launch failed. Use exec_mode background or configure NETSPION_TERMINAL on Kali/Linux.")
        except (OSError, ValueError, TypeError) as exc:
            # OS exceptions can contain unredacted argv; never log str(exc).
            self.perror(f"Could not start {Path(command[0]).name}: {type(exc).__name__}. Check configuration and storage permissions.")
        return None
