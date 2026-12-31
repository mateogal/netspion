# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""HTTP boundary of the local dashboard. Only harmless Python tasks are started."""

from __future__ import annotations

import http.client
import json
import re
import socket
import sys
import threading
import time
import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch

from dashboard import server as web
from services import PlannedCommand, REGISTRY
from utils import projects, run_task as rt

import importlib.util
from pathlib import Path

_spec = importlib.util.spec_from_file_location("netspion_project_case", Path(__file__).with_name("test_projects.py"))
_cases = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_cases)


class PanelCase(_cases.ProjectCase):
    def setUp(self):
        super().setUp()
        self.web = web.Dashboard(0)
        threading.Thread(target=self.web.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
        self.addCleanup(self.web.server_close)
        self.addCleanup(self.web.shutdown)
        self.cookie = f"{self.web.cookie}={self.web.session}"

    def request(self, method, path, body=None, *, headers=None):
        base = {"Host": f"127.0.0.1:{self.web.port}", "Cookie": self.cookie}
        if method == "POST":
            base |= {"Content-Type": "application/json", "X-Netspion": "1"}
        base = {k: v for k, v in (base | (headers or {})).items() if v is not None}
        connection = http.client.HTTPConnection("127.0.0.1", self.web.port, timeout=15)
        try:
            connection.request(method, path, body if body is None or isinstance(body, bytes) else json.dumps(body), base)
            response = connection.getresponse()
            self.headers, content, kind = response.headers, response.read(), response.headers.get_content_type()
            return response.status, json.loads(content) if kind == "application/json" else content if kind == "application/zip" else content.decode()
        finally:
            connection.close()


class DashboardTests(PanelCase):
    def test_listens_on_loopback_only(self):
        self.assertEqual(self.web.server_address[0], "127.0.0.1")

    def test_every_data_route_requires_the_session(self):
        for headers in ({"Cookie": None}, {"Cookie": f"{self.web.cookie}=wrong"}, {"Cookie": "other=" + self.web.session}):
            for method, path in (("GET", "/api/state"), ("GET", "/api/overview"), ("GET", f"/api/projects/{self.id}/report"),
                                 ("POST", f"/api/projects/{self.id}/run"), ("POST", "/api/projects"),
                                 ("POST", "/api/copies"), ("GET", "/api/copies/x")):
                with self.subTest(path=path, headers=headers):
                    self.assertEqual(self.request(method, path, {} if method == "POST" else None, headers=headers)[0], 401)
            self.assertEqual(self.request("POST", "/api/restore", b"", headers={"Content-Type": "application/zip", **headers})[0], 401)

    def test_login_exchanges_the_token_for_a_strict_cookie(self):
        self.assertEqual(self.request("POST", "/api/login", {"token": "x"}, headers={"Cookie": None})[0], 401)
        self.assertEqual(self.request("POST", "/api/login", {"token": self.web.token}, headers={"Cookie": None})[0], 200)
        self.assertRegex(self.headers["Set-Cookie"], r"HttpOnly; SameSite=Strict")

    def test_other_sites_cannot_use_the_session(self):
        for headers, status in (({"Host": "evil.example"}, 421), ({"Origin": "http://evil.example"}, 403),
                                ({"Origin": "null"}, 403), ({"X-Netspion": None}, 403), ({"Content-Type": "text/plain"}, 403)):
            with self.subTest(headers=headers):
                self.assertEqual(self.request("POST", "/api/projects", {"name": "n", "client": "c"}, headers=headers)[0], status)
        self.assertEqual(len(projects.list_projects()), 1)

    def test_static_files_are_a_fixed_list(self):
        self.assertEqual(self.request("GET", "/")[0], 200)
        self.assertIn("script-src 'self'", self.headers["Content-Security-Policy"])
        for path in ("/../server.py", "/static/app.js", "/%2e%2e/server.py", "/api/projects/..", "/api/nope"):
            with self.subTest(path=path):
                self.assertGreaterEqual(self.request("GET", path)[0], 400)

    def test_page_script_never_parses_untrusted_html(self):
        scripts = sorted(web.STATIC.glob("*.js"))
        page = (web.STATIC / "index.html").read_text(encoding="utf-8")
        self.assertEqual(sorted(re.findall(r'src="/([\w.]+)"', page)), [path.name for path in scripts])
        for path in scripts:
            with self.subTest(script=path.name):
                self.assertEqual(self.request("GET", f"/{path.name}")[0], 200)
                self.assertIsNone(re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\b",
                                            path.read_text(encoding="utf-8")))

    def test_out_of_scope_and_invalid_launches_are_refused(self):
        self.scope()
        run = f"/api/projects/{self.id}/run"
        with patch.object(rt.subprocess, "Popen") as popen:
            for params, status, text in (({"network": "198.51.100.1"}, 409, "outside scope"), ({"network": ""}, 400, "empty"),
                                         ({"network": "192.0.2.1", "extra": "x"}, 400, "no admitido"), ({"network": 5}, 400, "no válidos")):
                with self.subTest(params=params):
                    code, body = self.request("POST", run, {"module": "active_info", "action": "tcp_port_scan", "params": params})
                    self.assertEqual(code, status)
                    self.assertIn(text, body["error"])
            popen.assert_not_called()

    def test_published_vulnerabilities(self):
        with patch.object(web.cves, "search", return_value={"items": []}) as search:
            self.assertEqual(self.request("GET", "/api/cves?source=nvd&q=apache%20tomcat&severity=high&days=30&page=2"), (200, {"items": []}))
            search.assert_called_once_with("nvd", "apache tomcat", "high", 30, False, 2, False)
            self.assertEqual(self.request("GET", "/api/cves", headers={"Cookie": None})[0], 401)
        with patch.object(web.cves, "_get", side_effect=web.cves.FeedError("sin conexión")), \
                patch.dict(web.cves._MEMORY, clear=True):
            self.assertEqual(self.request("GET", "/api/cves"), (502, {"error": "sin conexión"}))
            for query in ("days=x", "source=other", "source=nvd", "page=-1"):
                with self.subTest(query=query):
                    self.assertEqual(self.request("GET", "/api/cves?" + query)[0], 400)

    def test_page_scripts_do_not_declare_the_same_name_twice(self):
        # They share one global scope, where a repeated name stops the whole script.
        names = [name for path in web.STATIC.glob("*.js") for name in re.findall(
            r"^(?:async )?(?:function|const|let) (\w+)", path.read_text(encoding="utf-8"), re.MULTILINE)]
        self.assertEqual(sorted({name for name in names if names.count(name) > 1}), [])

    def test_the_project_list_summarizes_each_project_and_archiving_keeps_its_data(self):
        self.scope()
        projects.save_finding(self.id, {"title": "Uno", "severity": "high"})
        projects.save_finding(self.id, {"title": "Dos", "severity": "low", "status": "fixed"})
        code, _ = self.request("POST", f"/api/projects/{self.id}/archive", {"archived": True})
        self.assertEqual(code, 200)
        summary = self.request("GET", "/api/state")[1]["projects"][0]
        self.assertEqual((summary["archived"], summary["findings"], summary["open"], summary["running"], summary["scope"]["problem"]),
                         (True, 2, {"high": 1}, 0, ""))
        self.assertEqual(self.request("POST", f"/api/projects/{self.id}/archive", {"archived": "no"})[0], 400)
        self.assertEqual(self.request("POST", f"/api/projects/{self.id}/archive", {"archived": False})[0], 200)
        self.assertFalse(projects.load(self.id)["archived"])
        self.assertEqual(len(projects.load(self.id)["findings"]), 2)

    def test_deleting_needs_confirmation_and_an_empty_queue(self):
        path = f"/api/projects/{self.id}/delete"
        for body in ({}, {"confirm": True}, {"confirm": "other"}):
            with self.subTest(body=body):
                self.assertEqual(self.request("POST", path, body)[0], 400)
        self.assertEqual(self.request("POST", path, {"confirm": self.id}, headers={"Cookie": None})[0], 401)
        with patch.object(self.web.queue, "view", return_value={"waiting": ["Nmap"]}):
            self.assertEqual(self.request("POST", path, {"confirm": self.id})[0], 409)
        self.assertEqual(len(projects.list_projects()), 1)
        self.assertEqual(self.request("POST", path, {"confirm": self.id}), (200, {}))
        self.assertEqual(self.request("GET", "/api/state")[1]["projects"], [])
        self.assertEqual(self.request("GET", f"/api/projects/{self.id}")[0], 400)

    def test_tasks_show_their_phase_title_and_progress(self):
        self.scope()
        code = "import time; print('Connect Scan Timing: About 41.50% done; ETC', flush=True); time.sleep(60)"
        context = replace(projects.context(self.id), action="active_info.syn_port_scan")
        with patch("utils.scope.enforce"):
            record = rt.runBackground([sys.executable, "-c", code], context=context)
        try:
            deadline, task = time.monotonic() + 15, {}
            while time.monotonic() < deadline and not (task.get("progress") or {}).get("percent"):
                time.sleep(0.05)
                task = self.request("GET", f"/api/projects/{self.id}")[1]["tasks"][0]
            self.assertEqual((task["phase"], task["title"], task["progress"]["percent"]), ("scan", "Puertos TCP (Nmap SYN)", 41.5))
        finally:
            rt.endProcess(record.task_id)
        task = self.request("GET", f"/api/projects/{self.id}")[1]["tasks"][0]
        self.assertIsNone(task["progress"])

    def test_catalog_covers_the_phases(self):
        status, body = self.request("GET", "/api/catalog")
        self.assertEqual((status, body["phases"][0]["name"], body["phases"][-1]["name"]), (200, "recon", "report"))
        self.assertEqual([p["name"] for p in body["profiles"]], ["stealth", "balanced", "deep"])

    def test_plan_shows_the_command_without_the_secrets(self):
        self.scope()
        body = {"module": "web", "action": "nuclei", "params": {"url": "http://lab.htb/", "header": "X-Key: fixture-secret"}}
        status, plan = self.request("POST", f"/api/projects/{self.id}/plan", body)
        self.assertEqual((status, plan["commands"][0]["problem"]), (200, ""))
        self.assertIn("'{{header}}'", plan["commands"][0]["text"])
        self.assertNotIn("fixture-secret", str(plan))
        body["params"]["url"] = "http://example.com/"
        self.assertIn("outside scope", self.request("POST", f"/api/projects/{self.id}/plan", body)[1]["commands"][0]["problem"])

    def test_edited_commands_keep_the_program_the_scope_and_the_secrets_apart(self):
        self.scope()
        run = f"/api/projects/{self.id}/run"
        body = {"module": "web", "action": "nuclei", "params": {"url": "http://lab.htb/", "header": "X-Key: fixture-secret"}}
        with patch.object(rt, "runBackground", return_value=rt.ProcessRecord) as launch, \
             patch.object(rt.ProcessRecord, "task_id", "t", create=True):
            status, _ = self.request("POST", run, {**body, "commands": ["nuclei -u http://lab.htb/ -tags 'a b' -H '{{header}}'"]})
        self.assertEqual(status, 200)
        self.assertEqual(launch.call_args.args[0],
                         ["nuclei", "-u", "http://lab.htb/", "-tags", "a b", "-H", "X-Key: fixture-secret"])
        self.assertEqual(launch.call_args.kwargs["context"], replace(projects.context(self.id), action="web.nuclei"))
        with patch.object(rt.subprocess, "Popen") as popen:
            for commands, code, text in ((["nmap 192.0.2.1"], 400, "empezar por nuclei"), (["nuclei 'x"], 400, "comillas"),
                                         ([""], 400, "empezar por"), ([], 400, "no válidos"), ("nuclei", 400, "no válidos"),
                                         (["nuclei -u http://lab.htb/ -H '{{cookies}}'"], 400, "secreto"),
                                         (["nuclei -u http://example.com/"], 409, "outside scope"),
                                         (["nuclei -u http://lab.htb/ -proxy http://example.com"], 409, "does not cover"),
                                         (["nuclei -u http://lab.htb/; id"], 409, "")):
                with self.subTest(commands=commands):
                    status, answer = self.request("POST", run, {**body, "commands": commands})
                    self.assertEqual(status, code)
                    self.assertIn(text, answer["error"])
            popen.assert_not_called()

    def test_a_phase_is_queued_whole_or_not_at_all(self):
        queue, whois = f"/api/projects/{self.id}/queue", {"module": "passive_info", "action": "whois", "params": {"domain": "lab.htb"}}
        with patch.object(self.web.queue, "add") as add:
            for items in ([], "x", [5], [whois, {**whois, "params": {"domain": ""}}], [whois, {**whois, "action": "nope"}]):
                with self.subTest(items=items):
                    self.assertEqual(self.request("POST", queue, {"items": items})[0], 400)
            add.assert_not_called()
        # No scope yet: the refusal at launch time reaches the page.
        self.assertEqual(self.request("POST", queue, {"items": [whois]})[0], 200)
        deadline = time.monotonic() + 10
        while not (view := self.request("GET", f"/api/projects/{self.id}")[1]["queue"])["errors"] and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertEqual(view["waiting"], [])
        self.assertIn("No scope file", view["errors"][0])
        self.assertEqual(self.request("POST", queue + "-clear", {})[0], 200)

    def test_whole_flow_from_launch_to_report(self):
        action = REGISTRY["passive_info"].actions["whois"]
        command = PlannedCommand([sys.executable, "-c", "print('resultado <1>')"])
        with patch.object(type(action), "plan", return_value=[command]):
            status, body = self.request("POST", f"/api/projects/{self.id}/run",
                                        {"module": "passive_info", "action": "whois", "params": {"domain": "lab.htb"}})
        self.assertEqual(status, 200, body)
        task, deadline = body["started"][0], time.monotonic() + 15
        base = f"/api/projects/{self.id}"
        while self.request("GET", base)[1]["tasks"][0]["status"] == "running" and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(self.request("GET", f"{base}/output/{task}")[1]["lines"], ["resultado <1>"])
        self.assertEqual(self.request("GET", f"{base}/output/other")[0], 400)
        self.assertEqual(self.request("POST", f"{base}/stop", {"task_id": task})[0], 409)
        self.assertEqual(self.request("POST", f"{base}/evidence", {"task_id": task})[0], 200)
        status, body = self.request("POST", f"{base}/finding", {"title": "H", "severity": "low", "evidence": [task]})
        self.assertEqual((status, body["findings"][0]["evidence"]), (200, [task]))
        status, html = self.request("GET", f"{base}/report?download=1")
        self.assertEqual(status, 200)
        self.assertIn("resultado &lt;1&gt;", html)
        self.assertIn("attachment", self.headers["Content-Disposition"])
        self.assertIn("default-src 'none'", self.headers["Content-Security-Policy"])

    def test_a_copy_is_downloaded_once_and_can_be_recovered(self):
        self.launch("print('salida')")
        status, copy = self.request("POST", "/api/copies", {"projects": [self.id, self.id]})
        self.assertEqual((status, copy["name"].startswith(f"copia-{self.id}-")), (200, True))
        path = "/api/copies/" + copy["key"]
        status, content = self.request("GET", path)
        self.assertEqual((status, len(content), self.headers["Content-Type"], self.headers["Content-Disposition"]),
                         (200, copy["size"], "application/zip", f'attachment; filename="{copy["name"]}"'))
        self.assertEqual(self.request("GET", path)[0], 404)
        status, body = self.request("POST", "/api/restore", content, headers={"Content-Type": "application/zip"})
        self.assertEqual((status, len(body["projects"]), body["projects"][0]["again"], body["projects"][0]["tasks"]), (200, 1, True, 1))
        self.assertEqual(len(self.request("GET", "/api/state")[1]["projects"]), 2)

    def test_copies_nobody_downloads_are_discarded(self):
        for chosen in (None, [], self.id, [5], ["missing-000000"], [self.id, "../x"]):
            with self.subTest(chosen=chosen):
                self.assertEqual(self.request("POST", "/api/copies", {"projects": chosen})[0], 400)
        self.assertEqual(self.web.copies, {})
        with patch.object(web.threading, "Timer") as timer:
            key = web._save_copy(self.web.copies, {"projects": [self.id]})["key"]
        file = self.web.copies[key][1]
        timer.call_args.args[1]()
        self.assertEqual((self.web.copies, file.closed), ({}, True))
        self.assertEqual(self.request("GET", "/api/copies/" + key)[0], 404)

    def test_an_upload_that_is_not_a_whole_copy_from_this_page_changes_nothing(self):
        kind = {"Content-Type": "application/zip"}
        for headers, status in (({}, 403), ({**kind, "X-Netspion": None}, 403), ({**kind, "Origin": "http://evil.example"}, 403),
                                ({**kind, "Content-Length": "x"}, 411), ({**kind, "Content-Length": "-1"}, 411), (kind, 400)):
            with self.subTest(headers=headers):
                self.assertEqual(self.request("POST", "/api/restore", b"PK", headers=headers)[0], status)
        # The page must learn the reason even if the panel does not want what is still arriving.
        for path, headers, status in (("/api/restore", {**kind, "Cookie": None}, 401), ("/api/restore", {}, 403), ("/api/projects", {}, 413)):
            with self.subTest(path=path, status=status):
                self.assertEqual(self.request("POST", path, bytes(20_000_000), headers=headers)[0], status)
        with patch.object(web.shutil, "disk_usage", return_value=SimpleNamespace(free=1)):
            self.assertEqual(self.request("POST", "/api/restore", bytes(20_000_000), headers=kind)[0], 507)
        with socket.create_connection(("127.0.0.1", self.web.port), timeout=15) as connection:
            connection.sendall(f"POST /api/restore HTTP/1.1\r\nHost: 127.0.0.1:{self.web.port}\r\nCookie: {self.cookie}\r\nX-Netspion: 1\r\n"
                               "Content-Type: application/zip\r\nContent-Length: 900\r\n\r\nPK".encode())
            connection.shutdown(socket.SHUT_WR)  # the page was closed halfway
            answer = connection.makefile("rb").read().decode()
        self.assertIn(" 400 ", answer.splitlines()[0])
        self.assertIn("incompleta", answer)
        self.assertEqual([path.name for path in self.root.iterdir()], ["projects"])
        self.assertEqual(len(projects.list_projects()), 1)

    def test_the_home_page_tells_what_was_done_without_connecting(self):
        own, attached, loose = self.launch("print(1)"), self.launch("print(2)", project=False), self.launch("print(3)", project=False)
        projects.attach(self.id, [attached])
        projects.save_finding(self.id, {"title": "XSS", "severity": "low"})
        with patch.object(web.cves, "_get", side_effect=AssertionError("it must not connect")):
            status, body = self.request("GET", "/api/overview")
        self.assertEqual((status, body["older"], body["cves"]), (200, False, None))
        self.assertEqual({t["id"]: t["project"] for t in body["tasks"]}, {own: self.id, attached: self.id, loose: None})
        self.assertNotIn("print", json.dumps(body))
        finding = body["findings"][0]
        self.assertEqual((finding["project"], finding["title"], bool(finding["created_at"]), finding["closed_at"]), (self.id, "XSS", True, ""))
        with patch.object(web, "_MAX_HISTORY", 2):
            body = self.request("GET", "/api/overview")[1]
        self.assertEqual((len(body["tasks"]), body["older"]), (2, True))

    def test_bad_bodies_and_internal_errors_do_not_stop_the_server(self):
        for body in ([], "x", 5):
            self.assertEqual(self.request("POST", "/api/projects", body)[0], 400)
        self.assertEqual(self.request("POST", "/api/projects", {"name": 5, "client": []})[0], 400)
        with patch.object(projects, "list_projects", side_effect=OSError("secret-path")), patch.object(web.sys, "stderr"):
            status, body = self.request("GET", "/api/state")
        self.assertEqual(status, 500)
        self.assertNotIn("secret-path", str(body))
        self.assertEqual(self.request("GET", "/api/state")[0], 200)


if __name__ == "__main__":
    unittest.main()
