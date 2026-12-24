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
import hmac
import json
import re
import secrets
import shutil
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from Reporting import client_report
from services import REGISTRY, ToolInputError
from utils import evidence, projects, run_task as rt

STATIC = Path(__file__).with_name("static")
_FILES = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
          "/app.css": ("app.css", "text/css")}
_MAX_BODY = 2 * 1024 * 1024
_MAX_OUTPUT_LINES = 2000
_APP_CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
_REPORT_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"


class ApiError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


# ── Views of the data ────────────────────────────────────────────────────────


def _task_view(record: rt.ProcessRecord) -> dict:
    return {"id": record.task_id, "tool": Path(record.command[0]).name, "command": client_report.command_line(record),
            "status": record.status, "returncode": record.returncode, "started_at": record.started_at,
            "ended_at": record.ended_at, "attached": record.project is None}


def _modules() -> list[dict]:
    tools = sorted({tool for module in REGISTRY.values() for action in module.actions.values() for tool in action.tools})
    # In parallel: under WSL most of PATH is Windows folders, slow to look into.
    with ThreadPoolExecutor(16) as pool:
        missing = {tool for tool, path in zip(tools, pool.map(shutil.which, tools)) if path is None}
    result = []
    for module in REGISTRY.values():
        params = {spec.name: {"name": spec.name, "label": spec.label, "kind": spec.kind, "choices": spec.choices,
                              "default": spec.default, "secret": spec.secret} for spec in module.params}
        result.append({"name": module.name, "title": module.title, "actions": [
            {"name": action.name, "summary": action.summary, "needs": [params[n] for n in action.needs],
             "accepts": [params[n] for n in action.accepts],
             "tools": len(action.tools), "missing": [tool for tool in action.tools if tool in missing]}
            for action in module.actions.values()]})
    return result


def _project_view(project_id: str) -> dict:
    data = projects.load(project_id)
    return {"id": data["id"], "details": data["details"], "scope": projects.get_scope(project_id),
            "tasks": [_task_view(r) for r in projects.tasks(project_id)], "evidence": data["evidence"],
            "findings": client_report.ordered_findings(data), "pending": client_report.pending(data)}


def _state() -> dict:
    root = rt.get_results_root().absolute()
    return {
        "results_root": str(root),
        "temporary": root.is_relative_to("/tmp") or root.is_relative_to(Path(tempfile.gettempdir()).absolute()),
        "projects": [{"id": p["id"], "name": p["details"]["name"], "client": p["details"]["client"],
                      "created_at": p["created_at"], "findings": len(p["findings"])}
                     for p in projects.list_projects()],
    }


# ── Operations ───────────────────────────────────────────────────────────────


def _run(project_id: str, body: dict) -> dict:
    module = REGISTRY.get(str(body.get("module")))
    action = module.actions.get(str(body.get("action"))) if module else None
    params = body.get("params")
    if action is None or not isinstance(params, dict) or any(not isinstance(v, str) for v in params.values()):
        raise ApiError(400, "Acción o parámetros no válidos")
    if set(params) - {*action.needs, *action.accepts}:
        raise ApiError(400, "Parámetro no admitido por esta acción")
    context = projects.context(project_id)
    commands = action.plan(params, projects.results_directory(project_id, module.name))
    started, errors = [], []
    for command in commands:
        try:
            record = rt.runBackground(command.argv, command.save_path or projects.results_directory(
                project_id, module.name), cwd=command.cwd, context=context)
            started.append(record.task_id)
        except rt.ScopeError as exc:
            errors.append(str(exc))
        except FileNotFoundError:
            errors.append(f"{command.argv[0]} no está instalado o no está en el PATH")
        except (OSError, RuntimeError, ValueError) as exc:
            # OS errors can carry the unredacted argv.
            errors.append(f"No se pudo iniciar {command.argv[0]} ({type(exc).__name__})")
    if not started:
        raise ApiError(409, "; ".join(errors))
    return {"started": started, "errors": errors}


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


def _create(body: dict) -> dict:
    return {"id": projects.create(body.get("name"), body.get("client"))["id"]}


_PROJECT_POSTS = {
    "details": lambda pid, body: projects.update_details(pid, body),
    "scope": lambda pid, body: projects.set_scope(pid, body),
    "attach": lambda pid, body: projects.attach(pid, body.get("task_ids")),
    "evidence": lambda pid, body: projects.set_evidence(pid, body.get("items")),
    "finding": lambda pid, body: projects.save_finding(pid, body),
    "finding-delete": lambda pid, body: projects.delete_finding(pid, body.get("id")),
}


class Handler(BaseHTTPRequestHandler):
    server: "Dashboard"
    server_version, sys_version = "Netspion", ""
    timeout = 30

    def log_message(self, *_args) -> None:
        """Requests are not logged: they would only add noise to the console."""

    def _send(self, status: int, content: bytes, kind: str, headers: dict | None = None) -> None:
        self.send_response(status)
        for name, value in {
            "Content-Type": f"{kind}; charset=utf-8", "Content-Length": str(len(content)), "Cache-Control": "no-store",
            "Content-Security-Policy": _APP_CSP, "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer", "Cross-Origin-Resource-Policy": "same-origin",
            "Cross-Origin-Opener-Policy": "same-origin", **(headers or {}),
        }.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(content)

    def _json(self, value: object, status: int = 200, headers: dict | None = None) -> None:
        self._send(status, json.dumps(value, ensure_ascii=False).encode("utf-8"), "application/json", headers)

    def _authenticated(self) -> bool:
        cookies = (part.strip().partition("=") for part in self.headers.get("Cookie", "").split(";"))
        return any(name == self.server.cookie and hmac.compare_digest(value.encode(), self.server.session.encode())
                   for name, _, value in cookies)

    def _body(self) -> dict:
        if (self.headers.get("X-Netspion") != "1"
                or self.headers.get_content_type() != "application/json"
                or self.headers.get("Origin", self.server.origin(self.headers["Host"]))
                != self.server.origin(self.headers["Host"])):
            raise ApiError(403, "Petición rechazada")
        try:
            size = int(self.headers.get("Content-Length", ""))
        except ValueError:
            raise ApiError(411, "Falta el tamaño de la petición") from None
        if not 0 <= size <= _MAX_BODY:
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
            body = self._body() if method == "POST" else {}
            if method == "POST" and url.path == "/api/login":
                if not hmac.compare_digest(str(body.get("token", "")).encode(), self.server.token.encode()):
                    raise ApiError(401, "Token incorrecto")
                return self._json({}, headers={"Set-Cookie": f"{self.server.cookie}={self.server.session}; "
                                                             "HttpOnly; SameSite=Strict; Path=/"})
            if not self._authenticated():
                raise ApiError(401, "Sesión no iniciada: abre la dirección que muestra la terminal del panel")
            self._route(method, url.path, {k: v[-1] for k, v in parse_qs(url.query).items()}, body)
        except ApiError as exc:
            self._json({"error": str(exc)}, exc.status)
        except (projects.ProjectError, ToolInputError, rt.ScopeError) as exc:
            self._json({"error": str(exc)}, 400)
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:  # noqa: BLE001 - keep serving, without leaking details
            print(f"[dashboard] {type(exc).__name__} en {method} {urlsplit(self.path).path}", file=sys.stderr)
            self._json({"error": f"Error interno ({type(exc).__name__})"}, 500)

    def _route(self, method: str, path: str, query: dict, body: dict) -> None:
        if path == "/api/state" and method == "GET":
            return self._json(_state())
        if path == "/api/modules" and method == "GET":
            return self._json(_modules())
        if path == "/api/projects" and method == "POST":
            return self._json(_create(body))
        match = re.fullmatch(r"/api/projects/([a-z0-9-]+)(?:/([a-z-]+)(?:/([A-Za-z0-9_.-]+))?)?", path)
        if match:
            project_id, operation, item = match.groups()
            if method == "GET" and operation is None:
                return self._json(_project_view(project_id))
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
            if method == "POST" and item is None and operation in ("run", "stop"):
                return self._json((_run if operation == "run" else _stop)(project_id, body))
            if method == "POST" and item is None and operation in _PROJECT_POSTS:
                _PROJECT_POSTS[operation](project_id, body)
                return self._json(_project_view(project_id))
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
        self.token, self.session = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        self.cookie = f"netspion_{self.port}"  # cookies are shared between ports
        self.hosts = {f"127.0.0.1:{self.port}", f"localhost:{self.port}"}

    @staticmethod
    def origin(host: str) -> str:
        return f"http://{host}"

    @property
    def url(self) -> str:
        # In the fragment, so it never reaches a server log or a Referer.
        return f"http://127.0.0.1:{self.port}/#token={self.token}"


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m dashboard", description="Panel local de Netspion")
    parser.add_argument("--port", type=int, default=8765)
    port = parser.parse_args().port
    try:
        server = Dashboard(port)
    except (OSError, OverflowError) as exc:
        parser.exit(1, f"No se pudo abrir el puerto {port}: {type(exc).__name__}. Prueba con --port.\n")
    print(f"Panel de Netspion: {server.url}\nResultados: {rt.get_results_root()}\nCtrl+C para salir; "
          "las tareas en curso siguen ejecutándose.", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
