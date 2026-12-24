# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Pentest phases, profiles and the launch queue. No real tool is started."""

from __future__ import annotations

import tempfile
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import cmd2

from dashboard import launch_queue
from services import REGISTRY
from services.phases import NOT_IN_PHASES, PHASES, PROFILES
from utils import run_task as rt, scope

STEPS = [step for phase in PHASES for step in phase.steps]
TARGET = {"domain": "lab.htb", "url": "http://lab.htb/", "network": "192.0.2.1"}


class PhaseTests(unittest.TestCase):
    def test_every_action_is_in_one_phase_or_excluded_on_purpose(self):
        listed = [(step.module, step.action) for step in STEPS]
        self.assertEqual(len(listed), len(set(listed)))
        available = {(module.name, name) for module in REGISTRY.values() for name in module.actions}
        self.assertEqual(set(listed) | NOT_IN_PHASES, available)
        self.assertFalse(set(listed) & NOT_IN_PHASES)

    def test_every_step_has_a_group(self):
        self.assertEqual([step.action for step in STEPS if not step.group], [])

    def test_exploitation_is_never_part_of_an_automatic_run(self):
        for phase in PHASES:
            if phase.name in ("exploit", "post"):
                self.assertFalse([step.action for step in phase.steps if step.auto])

    def test_profiles_and_steps_only_set_parameters_that_exist(self):
        names = {spec.name for module in REGISTRY.values() for spec in module.params}
        for profile in PROFILES:
            self.assertLessEqual(set(profile.values), names, profile.name)
        for step in STEPS:
            action = REGISTRY[step.module].actions[step.action]
            self.assertLessEqual({*step.values, *step.requires}, {*action.needs, *action.accepts}, step.action)

    def test_every_automatic_step_plans_an_in_scope_command_with_every_profile(self):
        with tempfile.TemporaryDirectory() as folder:
            file = Path(folder) / "scope.yaml"
            file.write_text('schema_version: 1\nengagement: {lab_id: t, expires_at: "2999-01-01T00:00:00Z"}\n'
                            'network: {allowed_targets: ["192.0.2.1/32"], allowed_domains: [lab.htb]}\n')
            for profile in PROFILES:
                for step in STEPS:
                    if not step.auto:
                        continue
                    module = REGISTRY[step.module]
                    action, defaults = module.actions[step.action], {spec.name: spec.default for spec in module.params}
                    values = defaults | {"wordlist": "w", "dns_wordlist": "w"} | profile.values | step.values | TARGET
                    with self.subTest(profile=profile.name, action=step.action):
                        params = {name: values[name] for name in (*action.needs, *action.accepts)}
                        for command in action.plan(params, folder):
                            scope.enforce(command.argv, folder, file)

    def test_parameter_names_do_not_replace_cmd2_attributes(self):
        # Every parameter becomes a setting of its CLI shell.
        shell = cmd2.Cmd()
        for module in REGISTRY.values():
            for spec in module.params:
                self.assertFalse(hasattr(shell, spec.name), spec.name)


class LaunchQueueTests(unittest.TestCase):
    def setUp(self):
        self.running: set[str] = set()
        patcher = patch.object(rt, "list_processes", lambda: [
            SimpleNamespace(task_id=task, status="running") for task in set(self.running)])
        patcher.start()
        self.addCleanup(patcher.stop)
        self.queue = launch_queue.LaunchQueue(interval=0.01)
        self.addCleanup(self.queue.close)
        self.order: list[str] = []

    def item(self, name):
        def launch():
            self.running.add(name)
            self.order.append(name)
            return [name], []
        return name, launch

    def wait(self, condition):
        deadline = time.monotonic() + 10
        while not condition() and time.monotonic() < deadline:
            time.sleep(0.005)
        self.assertTrue(condition())

    def test_runs_in_order_a_few_at_a_time_and_can_be_cancelled(self):
        self.queue.add("p", [self.item(name) for name in "abcdef"])
        self.wait(lambda: len(self.order) == launch_queue.MAX_RUNNING)
        time.sleep(0.05)
        self.assertEqual(self.order, ["a", "b", "c"])
        self.assertEqual(self.queue.view("p")["waiting"], ["d", "e", "f"])
        self.running.discard("b")
        self.wait(lambda: self.order == ["a", "b", "c", "d"])
        self.queue.clear("p")
        self.running.clear()
        time.sleep(0.05)
        self.assertEqual((self.order, self.queue.view("p")["waiting"]), (["a", "b", "c", "d"], []))

    def test_a_busy_project_does_not_block_another(self):
        self.queue.add("p", [self.item(name) for name in "abcd"])
        self.wait(lambda: len(self.order) == 3)
        self.queue.add("q", [self.item("z")])
        self.wait(lambda: "z" in self.order)

    def test_failures_are_reported_and_do_not_stop_the_queue(self):
        def refused():
            raise rt.ScopeError("Blocked nmap: outside scope")

        def broken():
            raise OSError("argv with fixture-secret")

        self.queue.add("p", [("uno", refused), ("dos", broken), ("tres", lambda: ([], ["no está instalado"])), self.item("a")])
        self.wait(lambda: self.order == ["a"])
        self.assertEqual(self.queue.view("p")["errors"],
                         ["uno: Blocked nmap: outside scope", "dos: OSError", "tres: no está instalado"])

    def test_a_test_stays_visible_until_its_task_exists(self):
        # Otherwise the page sees nothing pending and stops refreshing.
        entered, leave = threading.Event(), threading.Event()
        self.queue.add("p", [("lento", lambda: (entered.set(), leave.wait(10), ([], []))[-1])])
        self.assertTrue(entered.wait(10))
        self.assertEqual(self.queue.view("p")["waiting"], ["lento"])
        leave.set()
        self.wait(lambda: not self.queue.view("p")["waiting"])

    def test_adding_more_keeps_the_limit_and_the_progress_count(self):
        self.queue.add("p", [self.item(name) for name in "abc"])
        self.wait(lambda: len(self.order) == 3 and not self.queue.view("p")["waiting"])
        self.queue.add("p", [self.item(name) for name in "de"])
        time.sleep(0.05)
        view = self.queue.view("p", self.running)
        self.assertEqual((self.order, view["done"], view["total"]), (["a", "b", "c"], 0, 5))
        self.running.discard("a")
        self.wait(lambda: self.order == ["a", "b", "c", "d"])
        self.wait(lambda: self.queue.view("p", self.running)["done"] == 1)

    def test_the_queue_has_a_limit(self):
        with self.assertRaises(ValueError):
            self.queue.add("p", [self.item("x")] * 1000)


if __name__ == "__main__":
    unittest.main()
