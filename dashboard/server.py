# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Local web dashboard for one operator, using only the standard library.

It can launch tools, so access is deliberately narrow: it listens on loopback
only; a random token printed at startup is exchanged for an HttpOnly cookie;
the Host header must be a loopback name (DNS rebinding); and changes require a
JSON body plus a custom header, which other sites cannot send.

Launching goes through ``services`` planners and ``run_task`` like the CLI, so
validation, project scope, redaction and process supervision are the same.
"""

from __future__ import annotations

import argparse
import contextlib
import hmac
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import sys
import tempfile
import threading
import time
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import BinaryIO
from urllib.parse import parse_qs, urlsplit

from Reporting import client_report
from dashboard.launch_queue import LaunchQueue
from services import REGISTRY, ToolInputError
from services.phases import PHASES, PROFILES
from utils import backup, cves, evidence, projects, run_task as rt
from utils.scope import enforce
from utils.storage import atomic_write, private_directory

STATIC = Path(__file__).with_name("static")
_FILES = {"/": ("index.html", "text/html"), "/app.css": ("app.css", "text/css"),
          **{f"/{name}.js": (f"{name}.js", "text/javascript") for name in ("ui", "browse", "home", "cves", "app")}}
_MAX_BODY = 2 * 1024 * 1024
_BLOCK = 1024 * 1024
_MAX_OUTPUT_LINES = 2000
_MAX_HISTORY = 5000
_APP_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
_REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


# ── Views of the data ────────────────────────────────────────────────────────


@lru_cache(maxsize=1024)
def _step_of(action: str, tool: str) -> tuple[str, str]:
    """Phase and title of a task; tasks from the CLI are matched by program."""
    steps = [(phase, step) for phase in PHASES for step in phase.steps]
    found = [(p, s) for p, s in steps if f"{s.module}.{s.action}" == action]
    if found:
        return found[0][0].name, found[0][1].title
    guess = next((p.name for p, s in steps if tool in REGISTRY[s.module].actions[s.action].tools), "")
    return guess, tool


def _task_view(record: rt.ProcessRecord) -> dict:
    tool = rt.program_name(record.command)
    phase, title = _step_of(record.action, tool)
    return {"action": record.action, "phase": phase, "title": title,
            "progress": evidence.progress(record.public_dict(), rt.get_results_root()) if record.status == "running" else None,
            "id": record.task_id, "tool": tool, "command": client_report.command_line(record),
            "status": record.status, "returncode": record.returncode, "started_at": record.started_at,
            "ended_at": record.ended_at, "attached": record.project is None}


def _default(spec) -> str:
    return spec.default or next((path for path in spec.candidates if Path(path).is_file()), "")


def _catalog() -> dict:
    """Phases with everything the page needs to show and launch each step."""
    tools = sorted({tool for module in REGISTRY.values() for action in module.actions.values() for tool in action.tools})
    # In parallel: under WSL most of PATH is Windows folders, slow to look into.
    with ThreadPoolExecutor(16) as pool:
        missing = {tool for tool, path in zip(tools, pool.map(shutil.which, tools)) if path is None}
    params = {module.name: {spec.name: {"name": spec.name, "label": spec.label, "kind": spec.kind,
                                        "choices": spec.choices, "default": _default(spec), "secret": spec.secret}
                            for spec in module.params} for module in REGISTRY.values()}

    def step_view(step) -> dict:
        action = REGISTRY[step.module].actions[step.action]
        return {"module": step.module, "action": step.action, "title": step.title, "group": step.group, "auto": step.auto, "note": step.note,
                "values": step.values, "requires": step.requires, "needs": [params[step.module][n] for n in action.needs],
                "accepts": [params[step.module][n] for n in action.accepts],
                "tools": len(action.tools), "missing": [tool for tool in action.tools if tool in missing]}

    return {"phases": [{"name": phase.name, "title": phase.title, "goal": phase.goal, "cli": phase.cli,
                        "steps": [step_view(step) for step in phase.steps]} for phase in PHASES],
            "profiles": [{"name": p.name, "title": p.title, "summary": p.summary, "values": p.values} for p in PROFILES]}


def _project_view(project_id: str, queue: LaunchQueue) -> dict:
    data = projects.load(project_id)
    tasks = projects.tasks(project_id)
    return {"id": data["id"], "archived": data.get("archived", False), "details": data["details"], "scope": projects.get_scope(project_id),
            "tasks": [_task_view(r) for r in tasks], "evidence": data["evidence"],
            "findings": client_report.ordered_findings(data), "pending": client_report.pending(data),
            "queue": queue.view(project_id, {r.task_id for r in tasks if r.status == "running"})}


@lru_cache(maxsize=512)
def _scope_of(project_id: str, _version: tuple, _minute: int) -> dict:
    """The verdict changes with the file and with time, so it is kept for a minute at most."""
    return projects.get_scope(project_id)


def _scope_verdict(project_id: str) -> dict:
    try:
        info = projects.scope_path(project_id).stat()
        version = (str(rt.get_results_root()), info.st_mtime_ns, info.st_size)
    except OSError:
        return projects.get_scope(project_id)
    return _scope_of(project_id, version, int(time.time() // 60))


def _summary(project: dict, own: dict[str | None, list[rt.ProcessRecord]]) -> dict:
    """What the project list shows, without opening the project."""
    attached = set(project["attached"])
    tasks = own.get(project["id"], []) + [r for r in own.get(None, []) if r.task_id in attached]
    scope = _scope_verdict(project["id"])
    opened = [f["severity"] for f in project["findings"] if f["status"] == "open"]
    return {"id": project["id"], "name": project["details"]["name"], "client": project["details"]["client"],
            "archived": project.get("archived", False), "created_at": project["created_at"],
            "last_activity": max([project["created_at"], *(r.started_at for r in tasks)]),
            "tasks": len(tasks), "running": sum(r.status == "running" for r in tasks),
            "findings": len(project["findings"]), "open": {s: opened.count(s) for s in projects.SEVERITIES if s in opened},
            "scope": {"problem": scope["problem"], "expires_at": scope["expires_at"]}}


def _state() -> dict:
    root = rt.get_results_root().absolute()
    own: dict[str | None, list[rt.ProcessRecord]] = {}
    for record in rt.list_processes():
        own.setdefault(record.project, []).append(record)
    return {
        "results_root": str(root),
        "temporary": root.is_relative_to("/tmp") or root.is_relative_to(Path(tempfile.gettempdir()).absolute()),
        "projects": [_summary(project, own) for project in projects.list_projects()],
    }


def _overview() -> dict:
    """What was done and when. The page groups it by day, in the time zone of who reads it."""
    listed, records = projects.list_projects(), rt.list_processes()
    owner = {task_id: project["id"] for project in listed for task_id in project["attached"]}
    tasks = []
    for record in records[:_MAX_HISTORY]:
        tool = rt.program_name(record.command)
        phase, title = _step_of(record.action, tool)
        tasks.append({"id": record.task_id, "project": record.project or owner.get(record.task_id), "phase": phase, "title": title, "tool": tool,
                      "status": record.status, "started_at": record.started_at, "ended_at": record.ended_at})
    findings = [{"project": project["id"], "created_at": f.get("created_at", ""), "closed_at": f.get("closed_at", ""),
                 **{key: f[key] for key in ("id", "title", "severity", "status")}} for project in listed for f in project["findings"]]
    return {"tasks": tasks, "older": len(records) > _MAX_HISTORY, "findings": findings, "cves": cves.latest()}


# ── Operations ───────────────────────────────────────────────────────────────


def _action(body: dict):
    """The requested action and its parameters, checked against what it declares."""
    module = REGISTRY.get(str(body.get("module")))
    action = module.actions.get(str(body.get("action"))) if module else None
    params = body.get("params")
    if action is None or not isinstance(params, dict) or any(not isinstance(v, str) for v in params.values()):
        raise ApiError(400, "Acción o parámetros no válidos")
    if set(params) - {*action.needs, *action.accepts}:
        raise ApiError(400, "Parámetro no admitido por esta acción")
    return module, action, params


def _secrets(module, params: dict) -> dict[str, str]:
    """``{{name}}`` marker -> value. The page only ever sees the markers."""
    return {"{{%s}}" % spec.name: params[spec.name] for spec in module.params if spec.secret and params.get(spec.name)}


def _edited(planned: list, texts: object, markers: dict[str, str]) -> list[list[str]]:
    """The operator's version of each planned command, still for the same program."""
    if not isinstance(texts, list) or len(texts) != len(planned) or any(not isinstance(t, str) for t in texts):
        raise ApiError(400, "Comandos no válidos")
    result = []
    for command, text in zip(planned, texts):
        try:
            argv = shlex.split(text)
        except ValueError:
            raise ApiError(400, "Hay comillas sin cerrar en el comando") from None
        if not argv or argv[0] != command.argv[0]:
            raise ApiError(400, f"El comando debe empezar por {command.argv[0]}")
        for marker, value in markers.items():
            argv = [part.replace(marker, value) for part in argv]
        if any(re.search(r"\{\{[a-zA-Z_]+\}\}", part) for part in argv):
            raise ApiError(400, "Falta el valor de un campo secreto usado en el comando")
        result.append(argv)
    return result


def _plan(project_id: str, body: dict) -> dict:
    """The commands an action would run, for the operator to review or edit."""
    module, action, params = _action(body)
    context = projects.context(project_id)
    markers = _secrets(module, params)
    shown = {**params, **{marker[2:-2]: marker for marker in markers}}
    commands = []
    for command in action.plan(shown, projects.results_directory(project_id, module.name)):
        try:
            enforce(command.argv, command.cwd, context.scope_file)
            problem = ""
        except rt.ScopeError as exc:
            problem = str(exc)
        commands.append({"text": shlex.join(command.argv), "problem": problem})
    return {"commands": commands}


def _launch(project_id: str, body: dict) -> tuple[list[str], list[str]]:
    module, action, params = _action(body)
    context = replace(projects.context(project_id), action=f"{module.name}.{action.name}")
    directory = projects.results_directory(project_id, module.name)
    commands = action.plan(params, directory)
    argvs = [command.argv for command in commands]
    if body.get("commands") is not None:
        argvs = _edited(commands, body["commands"], _secrets(module, params))
    started, errors = [], []
    for command, argv in zip(commands, argvs):
        try:
            record = rt.runBackground(argv, command.save_path or directory, cwd=command.cwd, context=context)
            started.append(record.task_id)
        except rt.ScopeError as exc:
            errors.append(str(exc))
        except FileNotFoundError:
            errors.append(f"{argv[0]} no está instalado o no está en el PATH")
        except (OSError, RuntimeError, ValueError) as exc:
            # OS errors can carry the unredacted argv.
            errors.append(f"No se pudo iniciar {argv[0]} ({type(exc).__name__})")
    return started, errors


def _run(project_id: str, body: dict) -> dict:
    started, errors = _launch(project_id, body)
    if not started:
        raise ApiError(409, "; ".join(errors))
    return {"started": started, "errors": errors}


def _enqueue(queue: LaunchQueue, project_id: str, body: dict) -> None:
    """Queue several tests, all of them or none."""
    projects.load(project_id)
    items = body.get("items")
    if not isinstance(items, list) or not items or any(not isinstance(item, dict) for item in items):
        raise ApiError(400, "No hay pruebas que lanzar")
    titles = {(step.module, step.action): step.title for phase in PHASES for step in phase.steps}
    launches = []
    for item in items:
        module, action, params = _action(item)
        action.plan(params, projects.results_directory(project_id, module.name))  # report bad parameters now
        request = {"module": module.name, "action": action.name, "params": params}
        launches.append((titles.get((module.name, action.name), action.summary),
                         lambda request=request: _launch(project_id, request)))
    queue.add(project_id, launches)


def _stop(project_id: str, body: dict) -> dict:
    record = projects.find_task(project_id, str(body.get("task_id")))
    if not rt.endProcess(record.task_id):
        raise ApiError(409, "La tarea no está en ejecución o no se pudo detener")
    return {}


def _output(project_id: str, task_id: str, query: dict) -> dict:
    stream = query.get("stream", "stdout")
    try:
        first = int(query.get("first", "1"))
    except ValueError:
        raise ApiError(400, "Línea no válida") from None
    if stream not in ("stdout", "stderr") or first < 1:
        raise ApiError(400, "Salida no válida")
    record = projects.find_task(project_id, task_id)
    read = evidence.read_lines(record.public_dict(), stream, first, first + _MAX_OUTPUT_LINES - 1,
                               rt.get_results_root())
    if read is None:
        raise ApiError(404, "La salida de esta tarea no está disponible")
    return {"first": first, "lines": read[0], "more": read[1], "task": _task_view(record)}


def _cves(query: dict) -> dict:
    """Published vulnerabilities. Not tied to a project: nothing about it is sent."""
    try:
        return cves.search(query.get("source", "kev"), query.get("q", ""), query.get("severity", ""), int(query.get("days", "0")),
                           query.get("testable") == "1", int(query.get("page", "0")), query.get("refresh") == "1")
    except ValueError as exc:
        raise ApiError(400, str(exc) if not str(exc).startswith("invalid literal") else "Búsqueda no válida") from None
    except cves.FeedError as exc:
        raise ApiError(502, str(exc)) from None


def _create(body: dict) -> dict:
    return {"id": projects.create(body.get("name"), body.get("client"))["id"]}


def _delete(queue: LaunchQueue, project_id: str, body: dict) -> dict:
    if body.get("confirm") != project_id:
        raise ApiError(400, "Falta confirmar qué proyecto se elimina")
    if queue.view(project_id)["waiting"]:
        raise ApiError(409, "Hay pruebas en espera: cancélalas antes de eliminar")
    projects.delete(project_id)
    return {}


def _temporary() -> BinaryIO:
    """A file without a name: it disappears when closed, even if the panel is killed."""
    return tempfile.TemporaryFile(dir=private_directory(rt.get_results_root()))


def _save_copy(copies: dict, body: dict) -> dict:
    """Prepare a copy of the projects, to be downloaded once."""
    project_ids = body.get("projects")
    if not isinstance(project_ids, list) or not project_ids or any(not isinstance(i, str) for i in project_ids):
        raise ApiError(400, "Elige qué proyectos guardar")
    project_ids = list(dict.fromkeys(project_ids))
    file = _temporary()
    try:
        backup.save(project_ids, file)
        name, size = backup.file_name(project_ids), file.seek(0, os.SEEK_END)
    except BaseException:
        file.close()
        raise
    key = secrets.token_urlsafe(16)
    copies[key] = (name, file)

    def forget() -> None:
        if waiting := copies.pop(key, None):
            waiting[1].close()

    late = threading.Timer(60, forget)  # the page asks for it at once, unless its window was closed
    late.daemon = True
    late.start()
    return {"key": key, "name": name, "size": size}


_TASK_POSTS = {"run": _run, "stop": _stop, "plan": _plan}
_PROJECT_POSTS = {
    "details": lambda pid, body: projects.update_details(pid, body),
    "archive": lambda pid, body: projects.set_archived(pid, body.get("archived")),
    "scope": lambda pid, body: projects.set_scope(pid, body),
    "attach": lambda pid, body: projects.attach(pid, body.get("task_ids")),
    "evidence": lambda pid, body: projects.save_evidence(pid, body),
    "evidence-move": lambda pid, body: projects.move_evidence(pid, body.get("task_id"), body.get("step")),
    "evidence-delete": lambda pid, body: projects.delete_evidence(pid, body.get("task_id")),
    "finding": lambda pid, body: projects.save_finding(pid, body),
    "finding-delete": lambda pid, body: projects.delete_finding(pid, body.get("id")),
}


class Handler(BaseHTTPRequestHandler):
    server: "Dashboard"
    server_version, sys_version = "Netspion", ""
    timeout = 30

    def log_message(self, *_args) -> None:
        """Requests are not logged: they would only add noise to the console."""

    def _start(self, status: int, kind: str, size: int, headers: dict | None = None) -> None:
        self.send_response(status)
        for name, value in {
            "Content-Type": kind, "Content-Length": str(size), "Cache-Control": "no-store",
            "Content-Security-Policy": _APP_CSP, "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer", "Cross-Origin-Resource-Policy": "same-origin",
            "Cross-Origin-Opener-Policy": "same-origin", **(headers or {}),
        }.items():
            self.send_header(name, value)
        self.end_headers()

    def _send(self, status: int, content: bytes, kind: str, headers: dict | None = None) -> None:
        self._start(status, f"{kind}; charset=utf-8", len(content), headers)
        self.wfile.write(content)

    def _json(self, value: object, status: int = 200, headers: dict | None = None) -> None:
        self._send(status, json.dumps(value, ensure_ascii=False).encode("utf-8"), "application/json", headers)

    def _fail(self, status: int, message: str) -> None:
        with contextlib.suppress(OSError):  # the page is gone
            self._json({"error": message}, status)
            if self.command == "POST":
                # Hanging up with part of the body unread would hide the reason from the page.
                self.connection.shutdown(socket.SHUT_WR)
                while self.rfile.read(_BLOCK):
                    pass

    def _authenticated(self) -> bool:
        cookies = (part.strip().partition("=") for part in self.headers.get("Cookie", "").split(";"))
        return any(name == self.server.cookie and hmac.compare_digest(value.encode(), self.server.session.encode())
                   for name, _, value in cookies)

    def _require_session(self) -> None:
        if not self._authenticated():
            raise ApiError(401, "Sesión no iniciada: abre la dirección que muestra la terminal del panel")

    def _incoming(self, kind: str) -> int:
        """Size of the body, once sure that no other site can have sent it."""
        if (self.headers.get("X-Netspion") != "1"
                or self.headers.get_content_type() != kind
                or self.headers.get("Origin", self.server.origin(self.headers["Host"]))
                != self.server.origin(self.headers["Host"])):
            raise ApiError(403, "Petición rechazada")
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            size = -1
        if size < 0:
            raise ApiError(411, "Falta el tamaño de la petición")
        return size

    def _restore_copy(self) -> dict:
        size = self._incoming("application/zip")
        self._require_session()
        with _temporary() as file:
            full = ApiError(507, "No queda espacio en el disco para la copia. No se recuperó nada")
            if size > shutil.disk_usage(rt.get_results_root()).free * 0.9:
                raise full
            while size > 0:
                block = self.rfile.read(min(size, _BLOCK))
                if not block:
                    raise ApiError(400, "La copia llegó incompleta. No se recuperó nada")
                size -= len(block)
                try:
                    file.write(block)
                except OSError:
                    raise full from None
            return {"projects": backup.restore(file)}

    def _send_copy(self, key: str) -> None:
        name, file = self.server.copies.pop(key, ("", None))
        if file is None:
            raise ApiError(404, "Esta copia ya no está disponible: vuelve a guardarla")
        with file:
            size = file.seek(0, os.SEEK_END)
            file.seek(0)
            self.connection.settimeout(600)  # the browser may be asking where to save it
            self._start(200, "application/zip", size, {"Content-Disposition": f'attachment; filename="{name}"'})
            with contextlib.suppress(OSError):  # cancelled: the size tells the browser that it is incomplete
                shutil.copyfileobj(file, self.wfile, _BLOCK)

    def _body(self) -> dict:
        size = self._incoming("application/json")
        if size > _MAX_BODY:
            raise ApiError(413, "La petición es demasiado grande")
        try:
            body = json.loads(self.rfile.read(size))
        except (ValueError, RecursionError):
            raise ApiError(400, "JSON no válido") from None
        if not isinstance(body, dict):
            raise ApiError(400, "JSON no válido")
        return body

    def _handle(self, method: str) -> None:
        # The request body may be unread after an error; never reuse the socket.
        self.close_connection = True
        try:
            if self.headers.get("Host", "") not in self.server.hosts:
                raise ApiError(421, "Host no permitido")
            url = urlsplit(self.path)
            if method == "GET" and url.path in _FILES:
                name, kind = _FILES[url.path]
                return self._send(200, (STATIC / name).read_bytes(), kind)
            if method == "POST" and url.path == "/api/restore":
                return self._json(self._restore_copy())
            body = self._body() if method == "POST" else {}
            if method == "POST" and url.path == "/api/login":
                if not hmac.compare_digest(str(body.get("token", "")).encode(), self.server.token.encode()):
                    raise ApiError(401, "Token incorrecto")
                return self._json({}, headers={"Set-Cookie": f"{self.server.cookie}={self.server.session}; "
                                                             "HttpOnly; SameSite=Strict; Path=/"})
            self._require_session()
            self._route(method, url.path, {k: v[-1] for k, v in parse_qs(url.query).items()}, body)
        except ApiError as exc:
            self._fail(exc.status, str(exc))
        except (projects.ProjectError, ToolInputError, rt.ScopeError) as exc:
            self._fail(400, str(exc))
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # noqa: BLE001 - keep serving, without leaking details
            print(f"[dashboard] {type(exc).__name__} en {method} {urlsplit(self.path).path}", file=sys.stderr)
            self._fail(500, f"Error interno ({type(exc).__name__})")

    def _route(self, method: str, path: str, query: dict, body: dict) -> None:
        if path == "/api/state" and method == "GET":
            return self._json(_state())
        if path == "/api/overview" and method == "GET":
            return self._json(_overview())
        if path == "/api/catalog" and method == "GET":
            return self._json(_catalog())
        if path == "/api/cves" and method == "GET":
            return self._json(_cves(query))
        if path == "/api/projects" and method == "POST":
            return self._json(_create(body))
        if path == "/api/copies" and method == "POST":
            return self._json(_save_copy(self.server.copies, body))
        if path.startswith("/api/copies/") and method == "GET":
            return self._send_copy(path.removeprefix("/api/copies/"))
        match = re.fullmatch(r"/api/projects/([a-z0-9-]+)(?:/([a-z-]+)(?:/([A-Za-z0-9_.-]+))?)?", path)
        if match:
            project_id, operation, item = match.groups()
            if method == "GET" and operation is None:
                return self._json(_project_view(project_id, self.server.queue))
            if method == "GET" and operation == "unassigned" and item is None:
                projects.load(project_id)
                return self._json([_task_view(r) for r in projects.unassigned()])
            if method == "GET" and operation == "output" and item:
                return self._json(_output(project_id, item, query))
            if method == "GET" and operation == "report" and item is None:
                headers = {"Content-Security-Policy": _REPORT_CSP}
                if query.get("download"):
                    headers["Content-Disposition"] = f'attachment; filename="informe-{project_id}.html"'
                return self._send(200, client_report.build(project_id).encode("utf-8"), "text/html", headers)
            if method == "POST" and item is None and operation in _TASK_POSTS:
                return self._json(_TASK_POSTS[operation](project_id, body))
            if method == "POST" and item is None and operation == "delete":
                return self._json(_delete(self.server.queue, project_id, body))
            if method == "POST" and item is None and operation in ("queue", "queue-clear"):
                if operation == "queue":
                    _enqueue(self.server.queue, project_id, body)
                else:
                    self.server.queue.clear(project_id)
                return self._json(_project_view(project_id, self.server.queue))
            if method == "POST" and item is None and operation in _PROJECT_POSTS:
                _PROJECT_POSTS[operation](project_id, body)
                return self._json(_project_view(project_id, self.server.queue))
        raise ApiError(404, "No encontrado")

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")


class Dashboard(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, port: int):
        super().__init__(("127.0.0.1", port), Handler)
        self.port = self.server_address[1]
        self.queue = LaunchQueue()
        self.copies: dict[str, tuple[str, BinaryIO]] = {}  # prepared, waiting to be downloaded
        self.token, self.session = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self.cookie = f"netspion_{self.port}"  # cookies are shared between ports
        self.hosts = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}

    def server_close(self) -> None:
        super().server_close()
        self.queue.close()
        for _, file in list(self.copies.values()):
            file.close()

    @staticmethod
    def origin(host: str) -> str:
        return f"http://{host}"

    @property
    def url(self) -> str:
        # In the fragment, so it never reaches a server log or a Referer.
        return f"http://127.0.0.1:{self.port}/#token={self.token}"


def open_browser(server: Dashboard) -> Path | None:
    """Show the panel in the desktop browser, or do nothing without a desktop.

    On Linux other users can read the arguments of any process, so the address
    and its token travel in a private file, which is returned to be deleted.
    """
    if os.environ.get("WSL_DISTRO_NAME"):
        # Every argument stays with this Windows user; rundll32 is always there.
        command = ["/mnt/c/Windows/System32/rundll32.exe", "url.dll,FileProtocolHandler", "%s"]
        browser, address, page = webbrowser.GenericBrowser(command), server.url, None
    elif os.name == "nt":
        browser, address, page = webbrowser, server.url, None
    elif os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        page = private_directory(rt.get_results_root()) / f"panel-{server.port}.html"
        atomic_write(page, f'<!DOCTYPE html><meta http-equiv="refresh" content="0;url={server.url}">')
        browser, address = webbrowser, page.absolute().as_uri()
    else:
        return None
    threading.Thread(target=browser.open, args=(address,), daemon=True).start()
    return page


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m dashboard", description="Panel local de Netspion")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--open", action="store_true", help="abre el navegador")
    arguments = parser.parse_args()
    port, page = arguments.port, None
    try:
        server = Dashboard(port)
    except (OSError, OverflowError) as exc:
        parser.exit(1, f"No se pudo abrir el puerto {port}: {type(exc).__name__}. Prueba con --port.\n")
    print(f"Panel de Netspion: {server.url}\nResultados: {rt.get_results_root()}\nCtrl+C para salir; "
          "las tareas en curso siguen ejecutándose.", flush=True)
    try:
        if arguments.open:
            page = open_browser(server)
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if page:
            page.unlink(missing_ok=True)
