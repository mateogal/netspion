# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
from __future__ import annotations

import os
import shlex
import shutil

from utils import projects
from utils import run_task as rt
from utils import scope
from cmd2 import CommandSet, with_default_category


@with_default_category("Utils")
class UtilsCommandSet(CommandSet):
    def do_clear(self, arg):
        "Clear screen"
        self._cmd.poutput("\033[2J\033[H", end="")

    def do_scope(self, arg):
        "Show the authorized scope enforced on every launch (re-read each time)"
        context = rt.get_launch_context()
        for line in scope.describe(context.scope_file if context else None):
            self._cmd.poutput(line)

    def do_project(self, arg):
        "Client project for later launches: project [use ID | new CLIENT NAME | none]"
        try:
            words = shlex.split(str(arg))
            if words[:1] == ["use"] and len(words) == 2:
                rt.set_launch_context(projects.context(words[1]))
            elif words[:1] == ["new"] and len(words) == 3:
                created = projects.create(words[2], words[1])
                rt.set_launch_context(projects.context(created["id"]))
                self._cmd.poutput(f"Define its scope in the dashboard or in {projects.scope_path(created['id'])}")
            elif words == ["none"]:
                rt.set_launch_context(None)
            elif words:
                raise ValueError('Usage: project [use ID | new "CLIENT" "NAME" | none]')
        except (OSError, ValueError) as exc:
            self._cmd.perror(str(exc))
            return
        context = rt.get_launch_context()
        active = context.project if context else None
        if not words:
            for project in projects.list_projects():
                details = project["details"]
                mark = "*" if project["id"] == active else " "
                self._cmd.poutput(f"{mark} {project['id']}  {details['client']} - {details['name']}")
        self._cmd.poutput(f"Active project: {active or 'none'}")

    def do_check_processes(self, arg):
        "Show processes status"
        rt.showRunningProcs()

    def do_process_data(self, arg):
        "Show task output: process_data PID_OR_TASK_ID [--follow] [--lines N]"
        identifier, follow, lines = self._parse_log_args(arg)
        if identifier:
            rt.showProcessData(identifier, follow=follow, lines=lines)

    def do_process_errors(self, arg):
        "Show task errors: process_errors PID_OR_TASK_ID [--follow] [--lines N]"
        identifier, follow, lines = self._parse_log_args(arg)
        if identifier:
            rt.showProcessErrors(identifier, follow=follow, lines=lines)

    def do_exec_mode(self, arg):
        "Set/show execution mode: exec_mode [background|terminal] (aliases B/N)"
        value = str(arg).strip()
        if not value:
            print(f"Execution mode: {rt.get_execution_mode()}")
            return
        try:
            normalized = rt.set_execution_mode(value)
            print(f"Execution mode: {normalized}")
        except ValueError as exc:
            print(exc)

    def do_end_process(self, arg):
        "End a task gracefully: end_process PID_OR_TASK_ID"
        identifier = str(arg).strip()
        if not identifier:
            print("Usage: end_process PID_OR_TASK_ID")
            return
        rt.endProcess(identifier)

    @staticmethod
    def _parse_log_args(arg):
        try:
            tokens = shlex.split(str(arg))
        except ValueError as exc:
            print(f"Invalid arguments: {exc}")
            return None, False, 100
        if not tokens:
            print("A PID or task ID is required.")
            return None, False, 100
        identifier = tokens[0]
        follow = "--follow" in tokens
        lines = 100
        if "--lines" in tokens:
            try:
                position = tokens.index("--lines")
                lines = max(1, min(10000, int(tokens[position + 1])))
            except (ValueError, IndexError):
                print("--lines requires an integer between 1 and 10000.")
                return None, False, 100
        return identifier, follow, lines
