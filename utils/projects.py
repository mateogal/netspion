# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Client engagements: their scope, tasks, evidence selection and findings.

Everything about a project lives in ``<results_root>/projects/<id>/`` so one
client's data can be archived or deleted on its own:

    project.json   details, findings and which task output goes in the report
    scope.yaml     authorized targets, enforced on every launch of the project
    results/       logs and native tool output of tasks started in the project
    reports/       reports exported from the CLI
"""

from __future__ import annotations

import json
import re
import shutil
import threading
import unicodedata
import uuid
from contextlib import contextmanager
from datetime import date, datetime, timezone
from pathlib import Path

from utils import cvss
from utils import run_task as rt
from utils import scope
from utils.storage import atomic_write, contained_path, exclusive, patiently, private_directory, read_text

SEVERITIES = ("critical", "high", "medium", "low", "info")
FINDING_STATES = ("open", "fixed", "accepted")
MAX_EVIDENCE = 500
_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,60}")
_FINDING_ID = re.compile(r"[a-f0-9]{8}")
_TASK_ID = re.compile(r"[A-Za-z0-9_.-]{1,160}")
_LOCK = threading.Lock()

DETAILS = {  # field -> maximum length
    "name": 120, "client": 120, "company": 120, "tester": 120, "contact": 200, "classification": 60,
    "version": 20, "started_on": 10, "ended_on": 10, "executive_summary": 20000, "methodology": 20000,
    "limitations": 20000, "conclusion": 20000,
}
_FINDING_TEXT = {"title": 200, "affected": 4000, "description": 20000, "impact": 20000,
                 "remediation": 20000, "references": 4000}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ProjectError(ValueError):
    """Invalid project data; the message is safe to show."""


def _text(value: object, limit: int, label: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ProjectError(f"{label}: se esperaba texto")
    value = value.replace("\r\n", "\n").strip()
    if len(value) > limit:
        raise ProjectError(f"{label}: máximo {limit} caracteres")
    if any(ord(c) < 32 and c not in "\n\t" for c in value):
        raise ProjectError(f"{label}: contiene caracteres de control")
    return value


def slug(text: str) -> str:
    """The text in plain letters, for identifiers and file names."""
    plain = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", plain).strip("-")[:40].strip("-")


def _task_ids(value: object) -> list[str]:
    if not isinstance(value, list) or any(not isinstance(i, str) or not _TASK_ID.fullmatch(i) for i in value):
        raise ProjectError("Lista de tareas no válida")
    return list(dict.fromkeys(value))


# ── Storage ──────────────────────────────────────────────────────────────────


def _root() -> Path:
    return rt.get_results_root() / "projects"


def directory(project_id: str) -> Path:
    if not isinstance(project_id, str) or not _ID.fullmatch(project_id):
        raise ProjectError("Identificador de proyecto no válido")
    return contained_path(_root() / project_id, rt.get_results_root())


def scope_path(project_id: str) -> Path:
    return directory(project_id) / "scope.yaml"


def context(project_id: str) -> rt.LaunchContext:
    """What run_task needs to tag a launch and apply this project's scope."""
    load(project_id)
    return rt.LaunchContext(project_id, scope_path(project_id))


def results_directory(project_id: str, category: str) -> Path:
    return private_directory(directory(project_id) / "results" / category)


def load(project_id: str) -> dict:
    path = directory(project_id) / "project.json"
    try:
        data = json.loads(read_text(path))
    except FileNotFoundError:
        raise ProjectError(f"No existe el proyecto {project_id}") from None
    except (OSError, ValueError):
        raise ProjectError(f"No se pudo leer el proyecto {project_id}") from None
    if not isinstance(data, dict) or data.get("schema") != 1 or data.get("id") != project_id:
        raise ProjectError(f"El archivo del proyecto {project_id} no es válido")
    return data


def store(data: dict) -> None:
    atomic_write(directory(data["id"]) / "project.json", json.dumps(data, indent=2, ensure_ascii=False))


def list_projects() -> list[dict]:
    projects = []
    if _root().is_dir():
        for path in _root().iterdir():
            try:
                projects.append(load(path.name))
            except ValueError:
                continue
    return sorted(projects, key=lambda item: item["created_at"], reverse=True)


@contextmanager
def _one_at_a_time():
    """One change at a time, also when two panels are open on the same results."""
    try:
        with _LOCK, exclusive(rt.get_results_root() / ".projects.lock"):
            yield
    except TimeoutError:
        raise ProjectError("Otro panel está guardando cambios: inténtalo de nuevo") from None


@contextmanager
def _editing(project_id: str):
    """Read, modify and atomically replace; nothing is written on error."""
    with _one_at_a_time():
        data = load(project_id)
        yield data
        store(data)


def create(name: str, client: str) -> dict:
    name, client = _text(name, 120, "Nombre"), _text(client, 120, "Cliente")
    if not name or not client:
        raise ProjectError("Indica el cliente y el nombre del proyecto")
    data = {
        "schema": 1, "id": f"{slug(f'{client} {name}') or 'proyecto'}-{uuid.uuid4().hex[:6]}",
        "created_at": _now(),
        "details": {**dict.fromkeys(DETAILS, ""), "name": name, "client": client,
                    "classification": "Confidencial", "version": "1.0", "started_on": date.today().isoformat()},
        "attached": [], "evidence": [], "findings": [],
    }
    store(data)
    return data


def _clean_details(changes: object) -> dict:
    if not isinstance(changes, dict) or set(changes) - set(DETAILS):
        raise ProjectError("Datos del proyecto no válidos")
    clean = {key: _text(value, DETAILS[key], key) for key, value in changes.items()}
    for key in ("started_on", "ended_on"):
        if clean.get(key):
            try:
                date.fromisoformat(clean[key])
            except ValueError:
                raise ProjectError("Las fechas deben tener el formato AAAA-MM-DD") from None
    if any(key in clean and not clean[key] for key in ("name", "client")):
        raise ProjectError("El cliente y el nombre no pueden quedar vacíos")
    return clean


def update_details(project_id: str, changes: dict) -> dict:
    clean = _clean_details(changes)
    with _editing(project_id) as data:
        data["details"].update(clean)
    return data


def rebuild(copied: dict, project_id: str, renamed: dict[str, str]) -> dict:
    """The data of a project that comes from a copy, checked like what is typed in the panel.

    ``renamed`` is the identity on this computer of each task in the copy.
    """
    details, evidence = _clean_details(copied["details"]), [_clean_evidence(item) for item in copied["evidence"]]
    if not {"name", "client"} <= set(details) or len(evidence) > MAX_EVIDENCE:
        raise ProjectError("Datos del proyecto no válidos")
    for item in evidence:
        item["task_id"] = renamed.get(item["task_id"], item["task_id"])
    findings, chosen = [_clean_finding(item) for item in copied["findings"]], {item["task_id"] for item in evidence}
    for item, source in zip(findings, copied["findings"]):
        item["evidence"] = [i for i in (renamed.get(i, i) for i in item["evidence"]) if i in chosen]
        for key in ("created_at", "closed_at"):
            item[key] = datetime.fromisoformat(source[key]).isoformat(timespec="seconds") if source.get(key) else ""
    return {
        "schema": 1, "id": project_id, "archived": copied.get("archived") is True,
        "created_at": datetime.fromisoformat(copied["created_at"]).isoformat(timespec="seconds"),
        "details": {**dict.fromkeys(DETAILS, ""), **details}, "attached": [], "evidence": evidence, "findings": findings,
    }


def set_archived(project_id: str, archived: object) -> dict:
    """Hide a finished project from the active list. Its data stays untouched."""
    if not isinstance(archived, bool):
        raise ProjectError("Estado no válido")
    with _editing(project_id) as data:
        data["archived"] = archived
    return data


def delete(project_id: str) -> None:
    """Delete a project for good: details, scope, findings, tasks and their output.

    Tasks attached from the console are not part of it: they become unassigned.
    """
    with _one_at_a_time():
        if any(record.status == "running" for record in tasks(project_id)):
            raise ProjectError("Hay pruebas en marcha: espera a que terminen o detenlas antes de eliminar")
        path = directory(project_id)
        # Renamed first, so an interruption never leaves half a project in the list.
        doomed = contained_path(path.with_name(f".deleted-{project_id}-{uuid.uuid4().hex[:6]}"), rt.get_results_root())
        try:
            patiently(lambda: path.rename(doomed))
        except OSError:
            raise ProjectError("No se eliminó nada: otro programa está usando los archivos del proyecto") from None
    # Nobody looks for that folder any more, and deleting a large one must not hold up other changes.
    try:
        rt.forget_project(project_id)
        patiently(lambda: shutil.rmtree(doomed))
    except (OSError, RuntimeError):
        raise ProjectError(f"El proyecto ya no aparece en el panel, pero quedaron archivos sin borrar. Bórralos a mano: {doomed}") from None


# ── Scope ────────────────────────────────────────────────────────────────────


def get_scope(project_id: str) -> dict:
    """Editable values plus the verdict of the same check used on launch."""
    path = scope_path(project_id)
    result = {"targets": [], "domains": [], "bssids": [], "vpn_interface": "", "expires_at": "", "problem": ""}
    try:
        current = scope.load_scope(path)
        result.update(targets=[str(n) for n in current.networks], domains=list(current.domains),
                      bssids=list(current.bssids), vpn_interface=current.vpn_interface,
                      expires_at=current.expires_at.isoformat())
        scope.active_scope(path)
    except scope.ScopeError as exc:
        result["problem"] = "Todavía no se definió el alcance" if not path.exists() else str(exc)
    return result


def set_scope(project_id: str, values: dict) -> dict:
    import yaml

    if not isinstance(values, dict):
        raise ProjectError("Alcance no válido")
    load(project_id)
    content = {
        "schema_version": 1,
        "engagement": {"lab_id": project_id, "expires_at": values.get("expires_at")},
        "network": {
            "vpn_interface": _text(values.get("vpn_interface"), 32, "Interfaz"),
            "allowed_targets": values.get("targets") or [], "allowed_domains": values.get("domains") or [],
            "allowed_bssids": values.get("bssids") or [],
        },
    }
    path = scope_path(project_id)
    scope.parse_scope(content, path)  # refuse to store something that cannot be enforced
    with _one_at_a_time():
        load(project_id)  # writing would bring back the folder of a project deleted meanwhile
        atomic_write(path, yaml.safe_dump(content, sort_keys=False, allow_unicode=True))
    return get_scope(project_id)


# ── Tasks and evidence ───────────────────────────────────────────────────────


def tasks(project_id: str) -> list[rt.ProcessRecord]:
    """Tasks started in the project, plus earlier ones attached by hand."""
    attached = set(load(project_id)["attached"])
    return [r for r in rt.list_processes()
            if r.project == project_id or (r.project is None and r.task_id in attached)]


def unassigned() -> list[rt.ProcessRecord]:
    taken = {task_id for project in list_projects() for task_id in project["attached"]}
    return [r for r in rt.list_processes() if r.project is None and r.task_id not in taken]


def find_task(project_id: str, task_id: str) -> rt.ProcessRecord:
    record = next((r for r in tasks(project_id) if r.task_id == task_id), None)
    if record is None:
        raise ProjectError("La tarea no pertenece a este proyecto")
    return record


def attach(project_id: str, task_ids: object) -> dict:
    wanted = _task_ids(task_ids)
    with _editing(project_id) as data:
        if set(wanted) - {r.task_id for r in unassigned()}:
            raise ProjectError("Alguna tarea no existe o ya pertenece a un proyecto")
        data["attached"] += wanted
    return data


# Evidence changes one item at a time: with the whole list, a window that has
# been open for a while would undo what another one added.


def _clean_evidence(item: object) -> dict:
    if not isinstance(item, dict):
        raise ProjectError("Evidencia no válida")
    first, last = item.get("first", 1), item.get("last", 60)
    if type(first) is not int or type(last) is not int or not 1 <= first <= last or last - first >= 2000:
        raise ProjectError("Rango de líneas no válido (máximo 2000 líneas)")
    if item.get("stream", "stdout") not in ("stdout", "stderr"):
        raise ProjectError("Salida no válida")
    mask = item.get("mask", [])
    if not isinstance(mask, list) or len(mask) > 50:
        raise ProjectError("Lista de textos a ocultar no válida")
    return {
        "task_id": _task_ids([item.get("task_id")])[0], "title": _text(item.get("title"), 200, "Título"),
        "note": _text(item.get("note"), 8000, "Comentario"), "stream": item.get("stream", "stdout"),
        "first": first, "last": last, "mask": [m for m in (_text(v, 200, "Texto oculto") for v in mask) if m],
    }


def save_evidence(project_id: str, item: dict) -> dict:
    """Add the output of a task to the report, or replace what was chosen from it.

    Output is referenced by line ranges and read from the log when the report
    is built, so evidence cannot drift from what the tool actually printed.
    """
    clean = _clean_evidence(item)
    if clean["task_id"] not in {r.task_id for r in tasks(project_id)}:
        raise ProjectError("La evidencia debe ser una tarea de este proyecto")
    with _editing(project_id) as data:
        chosen = [e["task_id"] for e in data["evidence"]]
        if clean["task_id"] in chosen:
            data["evidence"][chosen.index(clean["task_id"])] = clean
        elif len(chosen) >= MAX_EVIDENCE:
            raise ProjectError(f"El informe admite {MAX_EVIDENCE} evidencias como máximo")
        else:
            data["evidence"].append(clean)
    return data


def move_evidence(project_id: str, task_id: object, step: object) -> dict:
    """Move it one place up (-1) or down (1) in the report."""
    if step not in (-1, 1):
        raise ProjectError("Movimiento no válido")
    with _editing(project_id) as data:
        items = data["evidence"]
        at = next((i for i, e in enumerate(items) if e["task_id"] == task_id), None)
        if at is not None and 0 <= at + step < len(items):
            items[at], items[at + step] = items[at + step], items[at]
    return data


def delete_evidence(project_id: str, task_id: object) -> dict:
    """Leave a task out of the report and unlink it from the findings."""
    with _editing(project_id) as data:
        data["evidence"] = [e for e in data["evidence"] if e["task_id"] != task_id]
        for finding in data["findings"]:
            finding["evidence"] = [i for i in finding["evidence"] if i != task_id]
    return data


# ── Findings ─────────────────────────────────────────────────────────────────


def _clean_finding(values: object) -> dict:
    if not isinstance(values, dict):
        raise ProjectError("Hallazgo no válido")
    finding = {key: _text(values.get(key), limit, key) for key, limit in _FINDING_TEXT.items()}
    if not finding["title"]:
        raise ProjectError("El hallazgo necesita un título")
    vector = _text(values.get("cvss_vector"), 100, "CVSS").upper()
    if vector:
        try:
            score = cvss.base_score(vector)
        except ValueError as exc:
            raise ProjectError(str(exc)) from None
        finding.update(cvss_vector=vector, cvss_score=score, severity=cvss.severity(score))
    else:
        finding.update(cvss_vector="", cvss_score=None, severity=values.get("severity"))
    finding["status"] = values.get("status", "open")
    if finding["severity"] not in SEVERITIES or finding["status"] not in FINDING_STATES:
        raise ProjectError("Severidad o estado no válidos")
    finding["evidence"] = _task_ids(values.get("evidence", []))
    finding["id"] = values.get("id") or uuid.uuid4().hex[:8]
    if not isinstance(finding["id"], str) or not _FINDING_ID.fullmatch(finding["id"]):
        raise ProjectError("Hallazgo no válido")
    return finding


def save_finding(project_id: str, values: dict) -> dict:
    """Create a finding, or replace the one whose id is given.

    When it was recorded and closed is noted here; it is unknown in those of earlier versions.
    """
    finding = _clean_finding(values)
    with _editing(project_id) as data:
        if set(finding["evidence"]) - {item["task_id"] for item in data["evidence"]}:
            raise ProjectError("Primero añade esas tareas al informe")
        positions = [i for i, f in enumerate(data["findings"]) if f["id"] == finding["id"]]
        if values.get("id") and not positions:
            raise ProjectError("El hallazgo ya no existe")
        before = data["findings"][positions[0]] if positions else {"created_at": _now(), "status": "open"}
        finding["created_at"] = before.get("created_at", "")
        finding["closed_at"] = "" if finding["status"] == "open" else _now() if before["status"] == "open" else before.get("closed_at", "")
        if positions:
            data["findings"][positions[0]] = finding
        else:
            data["findings"].append(finding)
    return data


def delete_finding(project_id: str, finding_id: str) -> dict:
    with _editing(project_id) as data:
        remaining = [f for f in data["findings"] if f["id"] != finding_id]
        if len(remaining) == len(data["findings"]):
            raise ProjectError("El hallazgo ya no existe")
        data["findings"] = remaining
    return data
