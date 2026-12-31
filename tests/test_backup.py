# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Copies of projects: what is saved comes back the same, and a bad copy leaves nothing behind."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import re
import shutil
import sys
import tempfile
import time
import unittest
import warnings
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import cmd2

from Reporting import client_report
from utils import backup, projects, run_task as rt
from utils.projects import ProjectError
from utils.utils_shell import UtilsCommandSet

_spec = importlib.util.spec_from_file_location("netspion_project_case", Path(__file__).with_name("test_projects.py"))
_cases = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_cases)


class BackupTests(_cases.ProjectCase):
    def save(self, *project_ids):
        copy = io.BytesIO()
        backup.save(list(project_ids or [self.id]), copy)
        return copy

    def rewrite(self, copy, changes, extra=()):
        """The copy with other contents: a function edits the JSON of that entry and None removes it."""
        result = io.BytesIO()
        with zipfile.ZipFile(copy) as source, zipfile.ZipFile(result, "w") as target, warnings.catch_warnings():
            warnings.simplefilter("ignore")  # repeated names are one of the cases
            for name in source.namelist():
                content, change = source.read(name), changes.get(name.removeprefix(f"projects/{self.id}/"), ...)
                if change is None:
                    continue
                if change is not ...:
                    data = json.loads(content)
                    change(data)
                    content = json.dumps(data)
                target.writestr(name, content)
            for name, content in extra:
                target.writestr(name, content)
        return result

    @contextlib.contextmanager
    def another_computer(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve() / "one" / "two"
            with patch.multiple(rt, DEFAULT_RESULTS_ROOT=root, PROCESS_DIR=root / "processes", PROCS={}):
                yield root

    def everything(self):
        return {path.relative_to(self.root): path.read_bytes() if path.is_file() else None for path in self.root.rglob("*")}

    def test_a_project_comes_back_the_same_on_another_computer(self):
        self.scope()
        folder = projects.results_directory(self.id, "t")
        own = self.launch("import sys; print('salida ñ'); print('aviso', file=sys.stderr)", "-o", str(folder / "salida.xml"))
        loose = self.launch("print('de la consola')", project=False)
        projects.attach(self.id, [loose])
        for task, title in ((own, "Una"), (loose, "Otra")):
            projects.save_evidence(self.id, {"task_id": task, "title": title, "mask": ["consola"]})
        projects.save_finding(self.id, {"title": "XSS", "severity": "high", "evidence": [own]})
        home, native = projects.directory(self.id), Path("results", "web", "volcado ñ", "tabla.bin")
        for path in (native, Path("reports", "informe.html")):
            (home / path).parent.mkdir(parents=True)
            (home / path).write_bytes(bytes(range(256)) * 9)
        os.utime(home / native, (1_700_000_000, 1_700_000_000))
        before, scope, report = projects.set_archived(self.id, True), projects.get_scope(self.id), client_report.build(self.id)

        copy = self.save()
        with zipfile.ZipFile(copy) as archive:
            for name in archive.namelist():
                if name.endswith(".json"):
                    self.assertNotIn(self.root.name, archive.read(name).decode(), "a path of this computer")
        with self.another_computer() as root:
            self.assertEqual(backup.restore(copy), [{"id": self.id, "client": "ACME <u>", "name": "Auditoría web",
                                                     "again": False, "tasks": 2, "findings": 1}])
            home = root / "projects" / self.id
            self.assertEqual(projects.load(self.id), {**before, "attached": []})
            self.assertEqual(projects.get_scope(self.id), scope)
            self.assertEqual(client_report.build(self.id), report)
            self.assertEqual({(r.task_id, r.pid, r.status, r.returncode) for r in projects.tasks(self.id)},
                             {(own, 0, "completed", 0), (loose, 0, "completed", 0)})
            self.assertEqual(Path(projects.find_task(self.id, own).stderr_path).read_text().strip(), "aviso")
            for path in (native, Path("reports", "informe.html")):
                self.assertEqual((home / path).read_bytes(), bytes(range(256)) * 9)
            self.assertAlmostEqual((home / native).stat().st_mtime, 1_700_000_000, delta=2)
            projects.delete(self.id)  # nothing of it is left apart
            self.assertEqual((rt.list_processes(), projects.list_projects()), ([], []))

    def test_recovering_next_to_the_original_does_not_touch_it(self):
        projects.update_details(self.id, {"name": "N" * 120})
        task = self.launch("print('salida')")
        projects.save_evidence(self.id, {"task_id": task, "title": "Una"})
        projects.save_finding(self.id, {"title": "XSS", "severity": "low", "evidence": [task]})
        copy, before, seen = self.save(), self.everything(), {("N" * 120, self.id, task)}
        for _ in range(3):
            [recovered] = backup.restore(copy)
            [record] = projects.tasks(recovered["id"])
            data = projects.load(recovered["id"])
            self.assertTrue(recovered["again"])
            self.assertRegex(recovered["name"], r"^N+ \(copia del \d\d/\d\d/\d{4}(, \d)?\)$")
            self.assertEqual(len(recovered["name"]), 120)
            self.assertEqual((data["evidence"][0]["task_id"], data["findings"][0]["evidence"]), (record.task_id, [record.task_id]))
            self.assertEqual(Path(record.stdout_path).read_text().strip(), "salida")
            seen.add((recovered["name"], recovered["id"], record.task_id))
        self.assertEqual([len(set(column)) for column in zip(*seen)], [4, 4, 4])
        self.assertEqual({path: content for path, content in self.everything().items() if path in before}, before)

    def test_a_tool_keeps_its_name_on_another_system(self):
        projects.save_evidence(self.id, {"task_id": self.launch("print(1)"), "title": "Una"})
        for program, name in (("C:\\Tools\\nmap.exe", "nmap.exe"), ("/usr/bin/nmap", "nmap")):
            with self.subTest(program=program):
                [recovered] = backup.restore(self.rewrite(self.save(), {"tasks.json": lambda data: data[0].update(command=[program, "-sV"])}))
                self.assertIn(f"<code>{name}</code>", client_report.build(recovered["id"]))

    def test_a_project_deleted_by_hand_does_not_mix_with_its_copy(self):
        self.launch("print('salida')")
        copy = self.save()
        shutil.rmtree(projects.directory(self.id))  # its tasks are still registered
        [recovered] = backup.restore(copy)
        self.assertNotEqual(recovered["id"], self.id)
        self.assertEqual((len(projects.tasks(recovered["id"])), len(rt.list_processes())), (1, 2))

    def test_a_running_task_is_saved_with_its_output_so_far_and_is_never_signalled(self):
        with contextlib.redirect_stdout(io.StringIO()):
            record = rt.runBackground([sys.executable, "-c", "import time; print('a medias', flush=True); time.sleep(60)"],
                                      projects.results_directory(self.id, "t"), context=projects.context(self.id))
        try:
            deadline = time.monotonic() + 15
            while "a medias" not in Path(record.stdout_path).read_text() and time.monotonic() < deadline:
                time.sleep(0.05)
            copy = self.save()
        finally:
            with contextlib.redirect_stdout(io.StringIO()):
                rt.endProcess(record.task_id)
        with self.another_computer(), patch.object(os, "kill") as kill, patch.object(os, "killpg", create=True) as group:
            backup.restore(copy)
            [recovered] = projects.tasks(self.id)
            self.assertEqual((recovered.pid, recovered.status), (0, "unknown"))
            self.assertIn("a medias", Path(recovered.stdout_path).read_text())
            with contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual([rt.endProcess(identifier) for identifier in (0, "0", recovered.task_id)], [False] * 3)
                rt.showRunningProcs()
            self.assertEqual(output.getvalue().count("not found: 0"), 2)
            self.assertIn("PID: -", output.getvalue())
            kill.assert_not_called()
            group.assert_not_called()
            # Nor can the record say that it is running: PID 0 means the whole group on Linux.
            path = rt.PROCESS_DIR / f"{recovered.task_id}.json"
            path.write_text(json.dumps({**json.loads(path.read_text()), "status": "running"}))
            rt.PROCS.clear()
            self.assertEqual(rt.list_processes(), [])

    def test_a_damaged_or_altered_copy_leaves_nothing_behind(self):
        task = self.launch("print('salida')")
        projects.save_evidence(self.id, {"task_id": task, "title": "Una"})
        projects.save_finding(self.id, {"title": "XSS", "severity": "low", "evidence": [task]})
        good, before = self.save(), self.everything()
        plain = self.rewrite(good, {}).getvalue()
        encrypted = bytearray(plain)
        encrypted[plain.index(b"PK\x01\x02") + 8] |= 1
        prefix = f"projects/{self.id}/"

        def manifest(**values):
            return self.rewrite(good, {"netspion.json": lambda data: data.update(values)})

        def details(**values):
            return self.rewrite(good, {"project.json": lambda data: data["details"].update(values)})

        def data(**values):
            return self.rewrite(good, {"project.json": lambda data: data.update(values)})

        def tasks(**values):
            return self.rewrite(good, {"tasks.json": lambda data: data[0].update(values)})

        def extra(name, content=b"x"):
            return self.rewrite(good, {}, [(name, content)])

        cases = {
            "not a ZIP": (io.BytesIO(b"hola"), "dañado"), "empty": (io.BytesIO(), "dañado"),
            "cut": (io.BytesIO(plain[:-300]), "dañado"),
            "changed output": (io.BytesIO(plain.replace(b"salida", b"SALIDA")), "dañado"),
            "encrypted": (io.BytesIO(encrypted), "cifrada"), "repeated name": (extra(prefix + "tasks.json", b"[]"), "dañado"),
            "another kind of file": (self.rewrite(good, {"netspion.json": None}), "dañado"),
            "another format": (manifest(format="other"), "dañado"), "newer": (manifest(version=2), "más nueva"),
            "version as text": (manifest(version="1"), "más nueva"), "absurd date": (manifest(created_at="9999-12-31T23:59:59-23:59"), "dañado"),
            "no projects": (manifest(projects=[]), "dañado"), "repeated project": (manifest(projects=[self.id] * 2), "dañado"),
            "project outside": (manifest(projects=["../x"]), "proyecto"), "missing project": (manifest(projects=[self.id, "x-000000"]), "dañado"),
            "missing tasks": (self.rewrite(good, {"tasks.json": None}), "dañado"),
            "other schema": (data(schema=2), "dañado"), "findings": (data(findings=[{"title": "x", "severity": "none"}]), "Severidad"),
            "date of a finding": (data(findings=[{"title": "x", "severity": "low", "created_at": "ayer"}]), "dañado"),
            "evidence": (data(evidence=[{"task_id": task, "first": 0}]), "Rango"), "too much evidence": (data(evidence=[{"task_id": task}] * 501), "Datos"),
            "unknown field": (details(extra="x"), "Datos"), "control characters": (details(name="a\x1b[31m"), "control"), "no name": (details(name=""), "vacíos"),
            "running task": (tasks(status="running"), "dañado"), "task without date": (tasks(ended_at=None), "dañado"),
            "task identity": (tasks(task_id="../x"), "dañado"), "command as text": (tasks(command="id"), "dañado"),
            "huge command": (tasks(command=["x" * 70000]), "dañado"),
            **{f"task in {folder}": (tasks(folder=folder), "dañado") for folder in ("..", "results/../..", "/tmp", "C:/x", "results//x", "other", "")},
            **{f"file {name}": (extra(prefix + name), "dañado") for name in ("results/../../x", "results/./x", "reports//x")},
        }
        for case, (copy, reason) in cases.items():
            with self.subTest(case=case):
                with self.assertRaisesRegex(ProjectError, f"^No se recuperó nada: .*{reason}"):
                    backup.restore(copy)
                self.assertEqual(self.everything(), before)
        with patch.object(backup.shutil, "disk_usage", return_value=SimpleNamespace(free=100)), \
                self.assertRaisesRegex(ProjectError, "libres en el disco"):
            backup.restore(good)
        with patch.object(projects, "store", side_effect=OSError(28, "full")), self.assertRaisesRegex(ProjectError, "espacio"):
            backup.restore(good)  # at the last moment, with everything already in place
        self.assertEqual(self.everything(), before)

    def test_only_the_files_of_its_projects_are_taken_from_a_copy(self):
        names = ("../fuera.txt", "/fuera.txt", "C:/fuera.txt", "fuera.txt", "projects/fuera.txt", "projects/other/results/fuera.txt",
                 f"projects/{self.id}/fuera.txt", f"projects/{self.id}/../../fuera.txt", f"projects/{self.id}/other/fuera.txt")
        copy = self.rewrite(self.save(), {}, [(name, b"x") for name in names])
        with self.another_computer() as root:
            backup.restore(copy)
            self.assertEqual(list(root.parent.parent.rglob("fuera.txt")), [])
            self.assertEqual([path.name for path in (root / "projects" / self.id).iterdir()], ["project.json"])

    def test_a_copy_cannot_reach_what_belongs_to_another_project(self):
        copy, secret = self.save(), self.launch("print('de otro cliente')")
        projects.save_evidence(self.id, {"task_id": secret, "title": "Original"})
        reach = {"attached": [secret], "evidence": [{"task_id": secret, "title": "Copiada"}],
                 "findings": [{"title": "x", "severity": "low", "evidence": [secret]}]}
        [recovered] = backup.restore(self.rewrite(copy, {"project.json": lambda data: data.update(reach)}))
        self.assertEqual((projects.load(recovered["id"])["attached"], projects.tasks(recovered["id"])), ([], []))
        self.assertIn("de otro cliente", client_report.build(self.id))
        self.assertNotIn("de otro cliente", client_report.build(recovered["id"]))

    def test_names_that_are_not_possible_here_keep_their_content(self):
        for name, expected in (("normal ñ.txt", "normal ñ.txt"), ("a:b?.txt", "a_b_.txt"), ("a\\b", "a_b"), ("end. .", "end"), ("...", "_"),
                               ("NUL", "_NUL"), ("com1.txt", "_com1.txt"), ("nul .log", "_nul .log"), ("console.txt", "console.txt")):
            with self.subTest(name=name):
                self.assertEqual(backup._local_name(name, windows=True), expected)
                self.assertEqual(backup._local_name(name, windows=False), name)
        names = ("results/web/Loot", "results/web/loot/a.txt", "results/web/LOOT", "results/web/file", "results/web/file/a.txt",
                 "results/web/" + "/".join(["folder" * 9] * 5) + "/table.csv", "results/web/" + "ñ" * 200 + ".txt", "reports/a.txt", "reports/A.txt")
        copy = self.rewrite(self.save(), {}, [(f"projects/{self.id}/{name}", name) for name in names])
        with self.another_computer() as root:
            backup.restore(copy)
            found = [path.read_text(encoding="utf-8") for part in ("results", "reports")
                     for path in (root / "projects" / self.id / part).rglob("*") if path.is_file()]
        self.assertEqual(sorted(found), sorted(names))

    def test_saving_follows_no_links_and_never_overwrites(self):
        secret, target = self.root / "secret.txt", self.root / "copy.zip"
        secret.write_text("not for the client")
        folder = projects.results_directory(self.id, "t")
        with contextlib.suppress(OSError):  # Windows asks for a privilege
            (folder / "link.txt").symlink_to(secret)
        (folder / "file.txt").write_text("x")
        backup.save_file([self.id], target)
        with zipfile.ZipFile(target) as archive:
            self.assertEqual([name for name in archive.namelist() if "/results/" in name], [f"projects/{self.id}/results/t/file.txt"])
        if os.name != "nt":
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        content = target.read_bytes()
        with self.assertRaisesRegex(ProjectError, "Ya existe"):
            backup.save_file([self.id], target)
        self.assertEqual(target.read_bytes(), content)
        with self.assertRaises(ProjectError):
            backup.save_file([self.id, "missing-000000"], self.root / "other.zip")
        self.assertFalse((self.root / "other.zip").exists())

    def test_the_name_of_the_file_tells_what_is_inside(self):
        same, other = projects.create("Otra", "ACME <u>")["id"], projects.create("Externa", "Beta")["id"]
        day = r"-\d{4}-\d\d-\d\d\.zip"
        for chosen, name in (([self.id], self.id), ([self.id, same], "acme-u"), ([self.id, other], "netspion")):
            with self.subTest(name=name):
                self.assertRegex(backup.file_name(chosen), f"^copia-{re.escape(name)}{day}$")

    def test_the_console_saves_and_recovers(self):
        shell = cmd2.Cmd(auto_load_commands=False, command_sets=[UtilsCommandSet()])

        def console(line):
            shell.stdout = io.StringIO()
            with contextlib.redirect_stderr(io.StringIO()) as problems:
                shell.onecmd_plus_hooks(line)
            return shell.stdout.getvalue() + problems.getvalue()

        projects.update_details(self.id, {"client": "ACME\x9b31m"})  # an order for some terminals
        target = self.root / "copies" / "all.zip"
        target.parent.mkdir()
        self.assertIn("not encrypted", console(f"project export all {target}"))
        self.assertTrue(target.is_file())
        self.assertIn("Ya existe", console(f'project export {self.id} "{target}"'))
        output = console(f"project import '{target}'")
        self.assertIn("copia del", output)
        self.assertNotIn("\x9b", output + console("project"))
        self.assertEqual(len(projects.list_projects()), 2)
        self.assertIn(str(self.root), console(f"project export {self.id}"))  # without a file, next to the results
        [copy] = self.root.glob("copia-*.zip")
        self.assertIn("Recovered", console(f"project import {copy.name}"))
        self.assertIn("dañado", console(f"project import '{projects.scope_path(self.id).with_name('project.json')}'"))
        for wrong in ("project export", "project import", "project import a b", "project export a b c"):
            with self.subTest(wrong=wrong):
                self.assertIn("Usage", console(wrong))


if __name__ == "__main__":
    unittest.main()
