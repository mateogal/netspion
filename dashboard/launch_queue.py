# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Launches queued tests a few at a time, so a whole phase does not flood a client.

In memory only: closing the panel drops what has not started. Every launch still
goes through ``run_task``, which checks the scope at that moment.
"""

from __future__ import annotations

import itertools
import threading
from collections import deque
from dataclasses import dataclass, field
from typing import Callable, Collection

from utils import run_task as rt

MAX_RUNNING = 3  # per project
_MAX_QUEUED = 200
_MAX_ERRORS = 50


def _running() -> set[str]:
    return {record.task_id for record in rt.list_processes() if record.status == "running"}


@dataclass
class _Project:
    waiting: deque = field(default_factory=deque)  # (label, launch)
    launching: list[str] = field(default_factory=list)  # label taken from waiting, not a task yet
    started: list[str] = field(default_factory=list)  # task ids still being watched
    total: int = 0  # tests queued since the project was last idle
    errors: deque = field(default_factory=lambda: deque(maxlen=_MAX_ERRORS))


class LaunchQueue:
    def __init__(self, interval: float = 1.0):
        self._interval = interval
        self._projects: dict[str, _Project] = {}
        self._changed = threading.Condition()
        self._closed = False
        self._thread: threading.Thread | None = None

    def add(self, project_id: str, items: list[tuple[str, Callable]]) -> None:
        """Queue ``(label, launch)`` pairs; ``launch`` returns (task ids, errors)."""
        running = _running()
        with self._changed:
            project = self._projects.setdefault(project_id, _Project())
            if len(project.waiting) + len(items) > _MAX_QUEUED:
                raise ValueError("Hay demasiadas pruebas en espera")
            if not project.waiting and not project.launching:
                project.errors.clear()
                project.started = [task for task in project.started if task in running]
                project.total = len(project.started)
            project.total += len(items)
            project.waiting.extend(items)
            if self._thread is None:
                self._thread = threading.Thread(target=self._work, name="launch-queue", daemon=True)
                self._thread.start()
            self._changed.notify()

    def clear(self, project_id: str) -> None:
        with self._changed:
            if project_id in self._projects:
                project = self._projects[project_id]
                project.total -= len(project.waiting)
                project.waiting.clear()

    def view(self, project_id: str, running: Collection[str] = ()) -> dict:
        """``running`` holds the ids of tasks still running, to count what is finished."""
        with self._changed:
            project = self._projects.get(project_id, _Project())
            waiting = project.launching + [label for label, _ in project.waiting]
            active = sum(task in running for task in project.started)
            return {"waiting": waiting, "errors": list(project.errors), "total": project.total,
                    "done": max(0, project.total - len(waiting) - active)}

    def close(self) -> None:
        with self._changed:
            self._closed = True
            self._changed.notify()

    def _next(self) -> tuple[_Project, str, Callable] | None:
        running = _running()
        with self._changed:
            for project in self._projects.values():
                project.started = [task for task in project.started if task in running]
                if project.waiting and len(project.started) < MAX_RUNNING:
                    label, launch = project.waiting.popleft()
                    project.launching = [label]
                    return project, label, launch
        return None

    def _work(self) -> None:
        while True:
            with self._changed:
                self._changed.wait_for(lambda: self._closed or any(p.waiting for p in self._projects.values()))
                if self._closed:
                    return
            item = self._next()
            if item is None:
                with self._changed:
                    if self._changed.wait_for(lambda: self._closed, self._interval):
                        return
                continue
            project, label, launch = item
            try:
                started, errors = launch()
            except Exception as exc:  # noqa: BLE001 - one bad launch must not stop the rest
                # Only messages written for the operator; others may carry argv.
                started, errors = [], [str(exc) if isinstance(exc, ValueError) else type(exc).__name__]
            with self._changed:
                project.launching = []
                project.started += started
                project.errors.extend(f"{label}: {error}" for error in errors)
