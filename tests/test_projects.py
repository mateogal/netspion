# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Projects, evidence, findings and the client report, on harmless processes."""

from __future__ import annotations

import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from functools import partial
from pathlib import Path
from unittest.mock import patch

from Reporting import client_report
from services import REGISTRY
from utils import cvss, evidence, projects, run_task as rt
from utils.scope import ScopeError
from utils.storage import exclusive


class ProjectCase(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        for name, value in (("DEFAULT_RESULTS_ROOT", self.root), ("PROCESS_DIR", self.root / "processes"),
                            ("PROCS", {}), ("_CONTEXT", None)):
            patcher = patch.object(rt, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        environment = patch.dict(os.environ, {"NETSPION_SCOPE_FILE": str(self.root / "no-scope.yaml")})
        environment.start()
        self.addCleanup(environment.stop)
        self.id = projects.create("Auditoría web", "ACME <u>")["id"]

    def launch(self, code, *arguments, project=True):
        context = projects.context(self.id) if project else None
        with contextlib.redirect_stdout(io.StringIO()):
            record = rt.runBackground([sys.executable, "-c", code, *arguments], projects.results_directory(self.id, "t")
                                      if project else self.root / "loose", context=context)
        deadline = time.monotonic() + 15
        while rt._find_record(record.task_id).status == "running" and time.monotonic() < deadline:
            time.sleep(0.05)
        return record.task_id

    def scope(self, **changes):
        return projects.set_scope(self.id, {"targets": ["192.0.2.0/28"], "domains": ["lab.htb"], "bssids": [],
                                            "vpn_interface": "", "expires_at": "2999-01-01T00:00:00Z", **changes})


class ProjectTests(ProjectCase):
    def test_each_project_enforces_its_own_scope(self):
        context = projects.context(self.id)
        with self.assertRaisesRegex(rt.ScopeError, "No scope file"):
            rt.runBackground(["nmap", "192.0.2.1"], context=context)
        self.assertEqual(self.scope()["problem"], "")
        other = projects.create("Otro", "Beta")["id"]
        with patch.object(rt, "_start_background") as start:
            rt.runBackground(["nmap", "192.0.2.1"], context=context)
        self.assertEqual(start.call_args.kwargs["context"], context)
        for target, chosen in (("198.51.100.1", self.id), ("192.0.2.1", other)):
            with self.subTest(project=chosen), self.assertRaises(ScopeError):
                rt.runBackground(["nmap", target], context=projects.context(chosen))

    def test_invalid_scope_is_never_stored(self):
        self.scope()
        before = projects.scope_path(self.id).read_bytes()
        for change in ({"targets": ["0.0.0.0/0"]}, {"targets": "192.0.2.1"}, {"domains": ["*"]}, {"expires_at": ""}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.scope(**change)
        self.assertEqual(projects.scope_path(self.id).read_bytes(), before)
        self.assertIn("expired", self.scope(expires_at="2020-01-01T00:00:00Z")["problem"])

    def test_identifiers_cannot_leave_the_projects_folder(self):
        for bad in ("..", "../x", "a/b", "", None, "A", "x" * 80):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                projects.load(bad)

    def test_tasks_belong_to_one_project(self):
        mine, loose = self.launch("print(1)"), self.launch("print(2)", project=False)
        self.assertEqual([r.task_id for r in projects.tasks(self.id)], [mine])
        rt.PROCS.clear()  # as after a restart: ownership comes from disk
        self.assertEqual([r.task_id for r in projects.tasks(self.id)], [mine])
        other = projects.create("Otro", "Beta")["id"]
        projects.attach(self.id, [loose])
        for wanted in ([loose], [mine], ["missing"]):
            with self.subTest(wanted=wanted), self.assertRaises(projects.ProjectError):
                projects.attach(other, wanted)
        self.assertEqual(projects.unassigned(), [])
        with self.assertRaises(projects.ProjectError):
            projects.save_evidence(other, {"task_id": mine})

    def test_deleting_removes_only_that_project_and_its_tasks(self):
        self.scope()
        own, loose = self.launch("print('client data')"), self.launch("print('console')", project=False)
        projects.attach(self.id, [loose])
        other = projects.create("Otro", "Beta")["id"]
        output = Path(projects.find_task(self.id, own).stdout_path)
        self.assertTrue(output.is_file())
        projects.delete(self.id)
        self.assertEqual([p["id"] for p in projects.list_projects()], [other])
        self.assertEqual([p.name for p in (self.root / "projects").iterdir()], [other])
        self.assertFalse(output.exists())
        self.assertEqual([r.task_id for r in rt.list_processes()], [loose])
        self.assertEqual([r.task_id for r in projects.unassigned()], [loose])
        self.assertFalse((rt.PROCESS_DIR / f"{own}.json").exists())
        for identifier in (self.id, "../" + other, "", None):
            with self.subTest(identifier=identifier), self.assertRaises(projects.ProjectError):
                projects.delete(identifier)

    def test_a_project_with_running_tasks_or_files_in_use_is_not_deleted(self):
        with contextlib.redirect_stdout(io.StringIO()):
            record = rt.runBackground([sys.executable, "-c", "import time; time.sleep(30)"],
                                      projects.results_directory(self.id, "t"), context=projects.context(self.id))
            with self.assertRaisesRegex(projects.ProjectError, "en marcha"):
                projects.delete(self.id)
            with self.assertRaises(RuntimeError):
                rt.forget_project(self.id)
            rt.endProcess(record.task_id)
        with patch.object(Path, "rename", side_effect=PermissionError), self.assertRaisesRegex(projects.ProjectError, "No se eliminó nada"):
            projects.delete(self.id)
        self.assertEqual(len(projects.tasks(self.id)), 1)
        with patch.object(projects.shutil, "rmtree", side_effect=PermissionError), self.assertRaisesRegex(projects.ProjectError, "a mano"):
            projects.delete(self.id)
        self.assertEqual(projects.list_projects(), [])

    def test_two_programs_editing_a_project_keep_each_others_changes(self):
        save = "import sys; from utils import projects; projects.save_finding(sys.argv[1], {'title': 'Otro', 'severity': 'low'})"
        with projects._editing(self.id) as data:
            other = subprocess.Popen([sys.executable, "-c", save, self.id], cwd=Path(projects.__file__).parents[1],
                                     env={**os.environ, "NETSPION_RESULTS_DIR": str(self.root)})
            self.addCleanup(other.wait)
            with self.assertRaises(subprocess.TimeoutExpired):
                other.wait(2)  # it waits its turn instead of starting from data about to change
            data["findings"].append({"id": "00000001", "title": "Este"})
        self.assertEqual(other.wait(20), 0)
        self.assertEqual([f["title"] for f in projects.load(self.id)["findings"]], ["Este", "Otro"])
        with exclusive(self.root / ".projects.lock"), patch.object(projects, "exclusive", partial(exclusive, timeout=0)), \
                self.assertRaisesRegex(projects.ProjectError, "inténtalo de nuevo"):
            projects.update_details(self.id, {"tester": "Ana"})
        self.assertEqual(projects.update_details(self.id, {"tester": "Ana"})["details"]["tester"], "Ana")

    def test_nmap_progress_is_reported_while_running_and_left_out_of_the_output(self):
        task = self.launch("print('PORT STATE\\nStats: 0:00:02 elapsed; 0 hosts completed (1 up)\\n"
                           "SYN Stealth Scan Timing: About 12.07% done; ETC: 15:17\\n80/tcp open')")
        record = rt._find_record(task).public_dict()
        self.assertEqual(evidence.read_lines(record, "stdout", 1, 10, self.root), (["PORT STATE", "80/tcp open"], False))
        self.assertEqual(evidence.progress(record, self.root), {"percent": 12.1, "line": "80/tcp open"})

    def test_a_finished_task_is_read_again_only_if_its_metadata_changes(self):
        task = self.launch("print('x')")
        rt.PROCS.clear()
        path = rt.PROCESS_DIR / f"{task}.json"
        status = lambda: {r.task_id: r.status for r in rt.list_processes()}[task]
        self.assertEqual(status(), "completed")
        with patch.object(rt, "_valid_record") as valid:
            self.assertEqual(status(), "completed")
            valid.assert_not_called()
        data = json.loads(path.read_text(encoding="utf-8"))
        path.write_text(json.dumps(data | {"status": "terminated", "returncode": -15}), encoding="utf-8")
        self.assertEqual(status(), "terminated")
        path.unlink()
        self.assertNotIn(task, {r.task_id for r in rt.list_processes()})

    def test_evidence_is_saved_moved_and_removed_one_by_one(self):
        tasks = [self.launch(f"print({n})") for n in range(3)]
        order = lambda data: [tasks.index(e["task_id"]) for e in data["evidence"]]
        for task in tasks:
            projects.save_evidence(self.id, {"task_id": task})
        data = projects.save_evidence(self.id, {"task_id": tasks[1], "title": "Nuevo"})
        self.assertEqual((order(data), data["evidence"][1]["title"]), ([0, 1, 2], "Nuevo"))
        self.assertEqual(order(projects.move_evidence(self.id, tasks[2], -1)), [0, 2, 1])
        self.assertEqual(order(projects.move_evidence(self.id, tasks[0], -1)), [0, 2, 1])
        self.assertEqual(order(projects.delete_evidence(self.id, tasks[0])), [2, 1])
        # Another window had already removed it: nothing else changes.
        self.assertEqual(order(projects.delete_evidence(self.id, tasks[0])), [2, 1])
        self.assertEqual(order(projects.move_evidence(self.id, tasks[0], 1)), [2, 1])
        for bad in ({}, [], None, {"task_id": "missing"}, {"task_id": []}, {"task_id": tasks[0], "first": 5, "last": 4},
                    {"task_id": tasks[0], "last": 9999}, {"task_id": tasks[0], "stream": "x"}, {"task_id": tasks[0], "mask": "x"}):
            with self.subTest(bad=bad), self.assertRaises(projects.ProjectError):
                projects.save_evidence(self.id, bad)
        with self.assertRaises(projects.ProjectError):
            projects.move_evidence(self.id, tasks[1], 5)

    def test_removing_evidence_unlinks_it_from_findings(self):
        task = self.launch("print(1)")
        with self.assertRaises(projects.ProjectError):
            projects.save_finding(self.id, {"title": "x", "severity": "low", "evidence": [task]})
        projects.save_evidence(self.id, {"task_id": task})
        data = projects.save_finding(self.id, {"title": "x", "severity": "low", "evidence": [task]})
        self.assertEqual(data["findings"][0]["evidence"], [task])
        self.assertEqual(projects.delete_evidence(self.id, task)["findings"][0]["evidence"], [])

    def test_findings_are_validated_edited_and_deleted(self):
        data = projects.save_finding(self.id, {"title": "RCE", "severity": "info",
                                               "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"})
        finding = data["findings"][0]
        self.assertEqual((finding["cvss_score"], finding["severity"]), (9.8, "critical"))
        projects.save_finding(self.id, {**finding, "title": "Nuevo"})
        self.assertEqual([f["title"] for f in projects.load(self.id)["findings"]], ["Nuevo"])
        for bad in ({"title": ""}, {"title": "x"}, {"title": "x", "severity": "low", "cvss_vector": "CVSS:3.1/AV:N"},
                    {"title": "x", "severity": "low", "id": "deadbeef"}, {"title": "x", "severity": "low", "status": "?"}):
            with self.subTest(bad=bad), self.assertRaises(projects.ProjectError):
                projects.save_finding(self.id, bad)
        self.assertEqual(projects.delete_finding(self.id, finding["id"])["findings"], [])

    def test_a_finding_remembers_when_it_was_recorded_and_closed(self):
        def save(moment, **values):
            with patch.object(projects, "_now", return_value=moment):
                finding = projects.save_finding(self.id, {"title": "x", "severity": "low", **values})["findings"][0]
            return finding["id"], finding["created_at"], finding["closed_at"]

        first = save("day 1", created_at="made up")[0]
        for moment, status, closed in (("day 2", "open", ""), ("day 3", "fixed", "day 3"), ("day 4", "accepted", "day 3"), ("day 5", "open", ""), ("day 6", "fixed", "day 6")):
            self.assertEqual(save(moment, id=first, status=status), (first, "day 1", closed))
        data = projects.load(self.id)
        for key in ("created_at", "closed_at"):
            del data["findings"][0][key]  # as saved by an earlier version
        projects.store(data)
        self.assertEqual(save("day 7", id=first, status="fixed"), (first, "", ""))

    def test_cvss_reference_scores(self):
        for vector, score in (("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1), ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
                              ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8), ("AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9),
                              ("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.7), ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0)):
            with self.subTest(vector=vector):
                self.assertEqual(cvss.base_score("CVSS:3.1/" + vector), score)
        with self.assertRaises(ValueError):
            cvss.base_score("CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H")

    def test_cli_project_moves_results_and_scope(self):
        from Reporting.reporting import ReportingShell
        with contextlib.redirect_stdout(io.StringIO()), patch("utils.logger._LOG", unittest.mock.Mock()):
            shell = ReportingShell()
            self.assertEqual(shell.results_dir, self.root / "Reporting")
            shell.onecmd_plus_hooks(f"project use {self.id}")
            self.assertEqual(rt.get_launch_context().project, self.id)
            self.assertEqual(shell.results_dir, projects.directory(self.id) / "results" / "Reporting")
            shell.onecmd_plus_hooks("client_report")
            shell.onecmd_plus_hooks("project use nope")
            self.assertEqual(rt.get_launch_context().project, self.id)
            shell.onecmd_plus_hooks("project none")
            self.assertIsNone(rt.get_launch_context())
        self.assertEqual(len(list((projects.directory(self.id) / "reports").glob("*.html"))), 1)


class ReportTests(ProjectCase):
    def test_report_contains_only_the_selection_escaped_and_masked(self):
        task = self.launch("print('uno'); print('\\x1b[31m<script>dos</script>\\x1b[0m clave123'); print('tres')")
        unused = self.launch("print('no-seleccionada')")
        projects.save_evidence(self.id, {"task_id": task, "title": "T<i>", "note": "usa clave123", "first": 2, "last": 2,
                                         "mask": ["clave123"]})
        projects.save_finding(self.id, {"title": "XSS <img>", "severity": "high", "evidence": [task],
                                        "description": "Uno\n\n- a\n- b"})
        projects.update_details(self.id, {"classification": 'x"}</style><script>'})
        html = client_report.build(self.id)
        self.assertIn("&lt;script&gt;dos&lt;/script&gt; [oculto]", html)
        self.assertIn("Extracto: líneas 2 a 2", html)
        self.assertIn('<a href="#e1">E-01</a>', html)
        self.assertIn("<ul><li>a</li><li>b</li></ul>", html)
        for absent in ("clave123", "<script", "<img", "<u>", "<i>", "no-seleccionada", "uno\n", unused, str(self.root)):
            with self.subTest(absent=absent):
                self.assertNotIn(absent, html)
        self.assertEqual(html.count("</style>"), 1)

    def test_pending_lists_gaps_and_empties_when_complete(self):
        self.assertTrue(any("resumen ejecutivo" in note for note in client_report.pending(projects.load(self.id))))
        self.scope()
        projects.update_details(self.id, {k: "texto" for k in ("tester", "executive_summary", "methodology")}
                                | {"ended_on": "2026-01-02"})
        task = self.launch("print('ok')")
        projects.save_evidence(self.id, {"task_id": task, "first": 50, "last": 60})
        projects.save_finding(self.id, {"title": "x", "severity": "low", "evidence": [task], **dict.fromkeys(
            ("affected", "description", "impact", "remediation"), "texto")})
        self.assertEqual(client_report.pending(projects.load(self.id)),
                         [f"Evidencia «{task}»: las líneas elegidas están vacías."])
        projects.save_evidence(self.id, {"task_id": task})
        projects.save_finding(self.id, {**projects.load(self.id)["findings"][0], "evidence": [task]})
        self.assertEqual(client_report.pending(projects.load(self.id)), [])

    def test_a_long_output_is_cleaned_only_where_needed_and_checked_once(self):
        task = self.launch("print('Stats: 0:00:02 elapsed; 0 hosts completed (1 up)'); [print('linea', n) for n in range(1, 5001)]")
        record = projects.find_task(self.id, task)
        with patch.object(evidence, "clean", wraps=evidence.clean) as clean:
            self.assertEqual(evidence.read_lines(record.public_dict(), "stdout", 4998, 4999, self.root), (["linea 4998", "linea 4999"], True))
        self.assertEqual(clean.call_count, 3)  # the two lines and the one that may be a progress report
        projects.save_evidence(self.id, {"task_id": task, "first": 5001, "last": 5002})
        empty = lambda: any("vacías" in note for note in client_report.pending(projects.load(self.id)))
        with patch.object(evidence, "read_lines", wraps=evidence.read_lines) as read:
            self.assertEqual((empty(), empty(), read.call_count), (True, True, 1))
            with open(record.stdout_path, "a", encoding="utf-8") as log:
                log.write("una mas\n")
            self.assertEqual((empty(), empty(), read.call_count), (False, False, 2))

    def test_ffuf_progress_is_not_mixed_with_results(self):
        progress = ":: Progress: [3/4] :: Job [1/1] :: 0 req/sec :: Duration: [0:00:00] :: Errors: 0 ::"
        self.assertEqual(evidence.clean(progress * 2 + "admin   [Status: 200]"), "admin   [Status: 200]")
        self.assertEqual(evidence.clean(progress), progress)
        self.assertEqual(evidence.clean("old\x1b[2Knew"), "new")

    def test_log_lines_are_cleaned_and_bounded(self):
        log = self.root / "x.out.log"
        log.write_bytes(b"10%\r50%\r100%\r\n\x1b]0;title\x07ok\x00\n" + b"a" * 5000 + b"\nlast")
        record = {"task_id": "x", "stdout_path": str(log)}
        self.assertEqual(evidence.read_lines(record, "stdout", 1, 2, self.root), (["100%", "ok"], True))
        long, more = evidence.read_lines(record, "stdout", 3, 9, self.root)
        self.assertEqual((len(long[0]), long[1], more), (evidence.MAX_LINE + 4, "last", False))
        self.assertIsNone(evidence.read_lines({**record, "task_id": "y"}, "stdout", 1, 2, self.root))


class ActionDeclarationTests(unittest.TestCase):
    def test_actions_declare_exactly_the_inputs_and_tools_they_use(self):
        class Recorder(dict):
            def get(self, key, default=None):
                seen.add(key)
                return super().get(key, default)

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "list").touch()
            values = dict(network="192.0.2.0/28", domain="lab.htb", url="http://lab.htb", git_repo=folder, limit="5",
                          mtu="8", wordlist="w", dns_wordlist="w", request_file="r", pkt_fragment="Yes",
                          cve="CVE-2024-0001", nse_script="http-check")
            for module in REGISTRY.values():
                for action in module.actions.values():
                    with self.subTest(module=module.name, action=action.name):
                        seen = set()
                        commands = action.build(Recorder(values), root)
                        action.build(Recorder(values, urls_file=str(root / "list")), root)
                        self.assertEqual(seen, {*action.needs, *action.accepts})
                        self.assertEqual(tuple(c.argv[0] for c in commands), action.tools)


class RedactionTests(unittest.TestCase):
    def test_ports_are_not_treated_as_passwords(self):
        self.assertEqual(rt.redact_command(["/usr/bin/nmap", "-p", "8080", "h"])[2], "8080")
        self.assertEqual(rt.redact_command(["hydra", "-p", "fixture-secret"])[2], "<redacted>")
        self.assertEqual(rt.redact_command(["msfvenom", "--password", "fixture-secret"])[2], "<redacted>")


if __name__ == "__main__":
    unittest.main()
