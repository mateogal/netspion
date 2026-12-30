# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Copies of whole projects in one file, to keep them or take them to another computer.

It is an ordinary ZIP, not encrypted, that can also be opened by hand:

    netspion.json                 format, version, date and the projects inside
    projects/<id>/project.json    details, findings and chosen evidence
    projects/<id>/scope.yaml      authorized targets
    projects/<id>/tasks.json      its tasks, without the paths of the computer that ran them
    projects/<id>/results/...     logs and native output of the tools
    projects/<id>/reports/...     reports exported from the console

A copy may come from anybody, so restoring trusts nothing in it: the data passes
the same checks as what is typed in the panel, the files stay in the folder of
the new project, nothing that exists is replaced and an error leaves no trace.
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import re
import shutil
import stat
import time
import uuid
import zipfile
from datetime import date, datetime, timezone
from pathlib import Path
from typing import BinaryIO, Iterator

from utils import projects, run_task as rt
from utils.projects import ProjectError
from utils.storage import contained_path, patiently, private_directory, private_open

_FORMAT, _VERSION = "netspion-backup", 1
_FOLDERS = ("results", "reports")
_LOGS = (".out.log", ".err.log")
_LEVEL = 3  # leaves logs at a third of their size; higher levels gain little and take three times longer
_MAX_JSON = 64 * 1024 * 1024


def _reason(error: OSError) -> str:
    if error.errno == errno.ENOSPC:
        return "no queda espacio en el disco"
    return type(error).__name__ + (f" en {error.filename}" if error.filename else "")


# ── Saving ───────────────────────────────────────────────────────────────────


def file_name(project_ids: list[str]) -> str:
    """Suggested name for a copy of those projects."""
    clients = {projects.slug(projects.load(project_id)["details"]["client"]) for project_id in project_ids}
    name = project_ids[0] if len(project_ids) == 1 else clients.pop() if len(clients) == 1 else ""
    return f"copia-{name or 'netspion'}-{date.today().isoformat()}.zip"


def save_file(project_ids: list[str], path: Path) -> None:
    """Write the copy to a new file that only this user can read."""
    try:
        target = open(path, "xb", opener=lambda name, flags: os.open(name, flags, 0o600))
    except FileExistsError:
        raise ProjectError(f"Ya existe {path}") from None
    try:
        with target:
            save(project_ids, target)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def save(project_ids: list[str], target: BinaryIO) -> None:
    """Write a copy of those projects. Tests still running are saved with their output so far."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=_LEVEL, strict_timestamps=False) as archive:
            _write_json(archive, "netspion.json", {"format": _FORMAT, "version": _VERSION, "created_at": now, "projects": project_ids})
            for project_id in project_ids:
                _save_project(archive, project_id, now)
    except OSError as exc:
        raise ProjectError(f"No se pudo hacer la copia: {_reason(exc)}") from None


def _write_json(archive: zipfile.ZipFile, name: str, value: object) -> None:
    content = json.dumps(value, indent=2, ensure_ascii=False).encode("utf-8", "replace")
    if len(content) > _MAX_JSON:  # better now than when it is needed
        raise ProjectError("El proyecto tiene demasiados datos para una copia")
    archive.writestr(name, content)


def _save_project(archive: zipfile.ZipFile, project_id: str, now: str) -> None:
    data, home, tasks = projects.load(project_id), projects.directory(project_id), projects.tasks(project_id)
    prefix = f"projects/{project_id}/"
    _write_json(archive, prefix + "project.json", data)
    _write_json(archive, prefix + "tasks.json", [_task(record, home, now) for record in tasks])
    used = set()
    for name, path in _files(home, tasks):
        name = name.encode("utf-8", "replace").decode()  # Linux allows names that are not text
        while name in used:
            name += "_"
        used.add(name)
        try:
            if stat.S_ISREG(path.lstat().st_mode):
                archive.write(path, prefix + name)
        except FileNotFoundError:
            continue  # a running tool may delete its temporary files
    projects.load(project_id)  # deleted meanwhile, this would not be a copy of it


def _folder(record: rt.ProcessRecord, home: Path) -> str:
    """Folder of its logs in the copy. Tasks attached from the console keep them outside the project."""
    folder = Path(record.stdout_path).parent
    if folder.is_relative_to(home / "results"):
        return folder.relative_to(home).as_posix()
    return (Path("results") / folder.relative_to(os.path.abspath(rt.get_results_root()))).as_posix()


def _task(record: rt.ProcessRecord, home: Path, now: str) -> dict:
    """What is worth keeping of a task: nothing that only makes sense on this computer."""
    return {"task_id": record.task_id, "folder": _folder(record, home), "action": record.action, "mode": record.mode,
            "command": rt.portable_command(record), "returncode": record.returncode, "started_at": record.started_at,
            "ended_at": record.ended_at or now, "status": "unknown" if record.status == "running" else record.status}


def _files(home: Path, tasks: list[rt.ProcessRecord]) -> Iterator[tuple[str, Path]]:
    """Name in the copy and path of everything the project keeps besides its data."""
    def fail(error: OSError) -> None:
        if not isinstance(error, FileNotFoundError):
            raise error  # os.walk would leave the folder out without saying so

    yield "scope.yaml", home / "scope.yaml"
    for part in _FOLDERS:
        for folder, _, names in os.walk(home / part, onerror=fail):
            for name in names:
                path = Path(folder, name)
                yield path.relative_to(home).as_posix(), path
    for record in tasks:
        if not Path(record.stdout_path).is_relative_to(home / "results"):
            for path in (record.stdout_path, record.stderr_path):
                yield f"{_folder(record, home)}/{Path(path).name}", Path(path)


# ── Restoring ────────────────────────────────────────────────────────────────


def restore(source: BinaryIO) -> list[dict]:
    """Recover every project of a copy, or none, and return what each one is called here.

    If an identity or a name is already in use, the recovered project gets another one.
    """
    try:
        with zipfile.ZipFile(source) as archive:
            return _restore(archive)
    except Exception as exc:
        if isinstance(exc, ProjectError):
            reason = str(exc)
        elif isinstance(exc, OSError) and (exc.filename or exc.errno == errno.ENOSPC):
            reason = _reason(exc)
        else:  # the ZIP, its compression, the JSON, the dates... each has its own way of saying that the data is wrong
            reason = "el archivo no es una copia de Netspion o está dañado"
        raise ProjectError(f"No se recuperó nada: {reason}") from exc


def _restore(archive: zipfile.ZipFile) -> list[dict]:
    entries: dict[str, zipfile.ZipInfo] = {}
    for info in archive.infolist():
        if info.flag_bits & 1:
            raise ProjectError("la copia está cifrada; descífrala antes")
        if info.filename in entries:
            raise zipfile.BadZipFile("repeated name")
        entries[info.filename] = info
    manifest = _read_json(archive, entries["netspion.json"])
    if manifest["format"] != _FORMAT:
        raise zipfile.BadZipFile("not a copy")
    if type(manifest["version"]) is not int or manifest["version"] > _VERSION:
        raise ProjectError("la copia es de una versión más nueva; actualiza Netspion")
    project_ids, made = manifest["projects"], datetime.fromisoformat(manifest["created_at"]).astimezone()
    if not isinstance(project_ids, list) or not project_ids or len(set(project_ids)) < len(project_ids):
        raise zipfile.BadZipFile("no projects")
    size = sum(info.file_size for info in entries.values())
    free = shutil.disk_usage(private_directory(rt.get_results_root())).free
    if size > free * 0.9:
        raise ProjectError(f"ocupa {size / 1e9:.1f} GB y quedan {free / 1e9:.1f} GB libres en el disco")

    known = {(p["details"]["client"], p["details"]["name"]) for p in projects.list_projects()}
    homes: list[Path] = []
    recovered, summaries = [], []
    try:
        for project_id in project_ids:
            homes.append(_reserve(project_id))
            recovered.append(_unpack(archive, entries, f"projects/{project_id}/", homes[-1]))
        for data, tasks in recovered:
            details, again = data["details"], 0
            name = details["name"]
            while (details["client"], details["name"]) in known:
                again += 1
                label = f" (copia del {made:%d/%m/%Y}{f', {again}' if again > 1 else ''})"
                details["name"] = name[:projects.DETAILS["name"] - len(label)] + label
            projects.store(data)  # until now the panel did not show it
            summaries.append({"id": data["id"], "client": details["client"], "name": details["name"], "again": again > 0,
                              "tasks": tasks, "findings": len(data["findings"])})
    except BaseException:
        for home in homes:
            with contextlib.suppress(OSError, RuntimeError, ValueError):
                rt.forget_project(home.name)
            with contextlib.suppress(OSError):
                patiently(lambda: shutil.rmtree(home))
        raise
    return summaries


def _read_json(archive: zipfile.ZipFile, info: zipfile.ZipInfo):
    if info.file_size > _MAX_JSON:
        raise zipfile.BadZipFile("too large")
    return json.loads(archive.read(info))


def _reserve(project_id: str) -> Path:
    """A new folder for the project, with another identity if its own is in use here."""
    taken = {record.project for record in rt.list_processes()}
    stem = project_id.rpartition("-")[0][:50] or "proyecto"
    while True:
        home = projects.directory(project_id)
        private_directory(home.parent)
        if project_id not in taken:
            try:
                home.mkdir(mode=0o700)
                return home
            except FileExistsError:
                pass
        project_id = f"{stem}-{uuid.uuid4().hex[:6]}"


def _unpack(archive: zipfile.ZipFile, entries: dict[str, zipfile.ZipInfo], prefix: str, home: Path) -> tuple[dict, int]:
    """Put the tasks and files of a project in its folder; returns its data and how many tasks it has."""
    copied, renamed, places = _read_json(archive, entries[prefix + "project.json"]), {}, {}
    if copied["schema"] != 1:
        raise zipfile.BadZipFile("unknown schema")
    for task in _read_json(archive, entries[prefix + "tasks.json"]):
        folder = private_directory(_inside(home, task["folder"]))
        record = rt.adopt(task, home.name, folder)
        renamed[task["task_id"]] = record.task_id
        places.update({f'{prefix}{task["folder"]}/{task["task_id"]}{log}': folder / f"{record.task_id}{log}" for log in _LOGS})
    data = projects.rebuild(copied, home.name, renamed)
    for name, info in entries.items():
        inner = name.removeprefix(prefix)
        if inner == name or name.endswith("/"):
            continue
        if inner == "scope.yaml":
            _extract(archive, info, home / inner)
        elif name in places:
            _extract(archive, info, places[name])
        elif inner.split("/")[0] in _FOLDERS:
            _extract(archive, info, _inside(home, inner), home / "results")
    return data, len(renamed)


def _inside(home: Path, name: str) -> Path:
    """Where a file of the copy goes: always in the results or the reports of the project."""
    parts = name.split("/")
    if parts[0] not in _FOLDERS or any(part in ("", ".", "..") for part in parts):
        raise zipfile.BadZipFile("name outside the project")
    return contained_path(home.joinpath(*map(_local_name, parts)), home)


def _local_name(name: str, windows: bool = os.name == "nt") -> str:
    """The name, or the closest one that Windows does not take for something else."""
    if windows:
        name = re.sub(r'[<>:"|?*\\\x00-\x1f]', "_", name).rstrip(" .") or "_"
        if re.fullmatch(r"(?i)(con|prn|aux|nul|conin\$|conout\$|(com|lpt)[\d¹²³]) *(\..*)?", name):
            name = "_" + name
    return name


def _extract(archive: zipfile.ZipFile, info: zipfile.ZipInfo, path: Path, main: Path | None = None) -> None:
    """Write one file, keeping its date. Reading it to the end checks that it is not damaged.

    A path that was fine where the copy was made may be impossible here: too
    long, or only different in case from another one. Given ``main``, such a
    file gets a short name in its folder or, if that is the problem, in ``main``.
    """
    short = f"{uuid.uuid4().hex[:8]}-{path.name[-60:]}"
    for place in (path, path.with_name(short), main / short) if main else (path,):
        try:
            target = private_open(place, "xb")
            break
        except (OSError, ValueError) as exc:
            problem = exc
    else:
        raise problem
    with target, archive.open(info) as source:
        shutil.copyfileobj(source, target, 1024 * 1024)
    with contextlib.suppress(OSError, OverflowError, ValueError):
        moment = time.mktime((*info.date_time, 0, 0, -1))
        os.utime(place, (moment, moment))
