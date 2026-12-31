# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Published vulnerabilities from official sources, and which local tests cover them.

- NVD (NIST): description, CVSS, affected products and references.
- CISA KEV: vulnerabilities known to be exploited.
- EPSS (FIRST): estimated probability of exploitation in the next 30 days.
- Nuclei's published index and the installed Nmap scripts: available tests.

Only the text the operator searches for and CVE identifiers leave the computer;
nothing about a client or a project does. Everything received is untrusted text.
"""

from __future__ import annotations

import json
import re
import shutil
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from utils import run_task as rt
from utils.storage import atomic_write, private_directory

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://api.first.org/data/v1/epss"
TEMPLATES = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json"

CVE_ID = re.compile(r"CVE-\d{4}-\d{4,19}")
SEVERITIES = ("critical", "high", "medium", "low")
PAGE = 25
_MAX_AGE = 12 * 3600
_RETRY = 300  # seconds before asking again a source that failed
_PERIOD = 900  # seconds that a search in NVD is remembered
_MAX_BYTES = 120 * 1024 * 1024
_LOCKS = {name: threading.Lock() for name in ("kev", "templates")}
_MEMORY: dict = {}
_FAILED: dict = {}


class FeedError(RuntimeError):
    """A source could not be read. The message is safe to show."""


# ── Reading the sources ──────────────────────────────────────────────────────


class _SameHost(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlsplit(newurl)[:2] != urlsplit(req.full_url)[:2]:
            raise urllib.error.URLError("redirected to another site")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _get(url: str, params: dict | None = None, timeout: int = 40) -> bytes:
    host = urlsplit(url).hostname
    query = "?" + urlencode(params) if params else ""
    # NVD has parameters without a value and refuses an empty one.
    request = urllib.request.Request(url + re.sub(r"=(?=&|$)", "", query), headers={"User-Agent": "Netspion"})
    try:
        with urllib.request.build_opener(_SameHost).open(request, timeout=timeout) as response:
            content = response.read(_MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        if exc.code in (403, 429, 503):
            raise FeedError(f"{host} limita las consultas seguidas. Espera medio minuto y repite.") from None
        raise FeedError(f"{host} respondió con el error {exc.code}.") from None
    except (OSError, ValueError):  # URLError and timeouts are OSError
        raise FeedError(f"No se pudo consultar {host}. Revisa la conexión a Internet.") from None
    if len(content) > _MAX_BYTES:
        raise FeedError(f"La respuesta de {host} es demasiado grande.")
    return content


def _json(url: str, params: dict | None = None) -> dict:
    try:
        data = json.loads(_get(url, params))
    except (ValueError, RecursionError):
        data = None
    if not isinstance(data, dict):
        raise FeedError(f"{urlsplit(url).hostname} devolvió datos que no se entienden.")
    return data


# ── Normalizing ──────────────────────────────────────────────────────────────


def _score(metrics: dict) -> tuple[float | None, str, str]:
    """Score, severity and vector: newest version 3 first, and NVD's own opinion."""
    for name in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        found = sorted(metrics.get(name) or [], key=lambda m: m.get("type") != "Primary")
        if found:
            data = found[0]["cvssData"]
            severity = str(data.get("baseSeverity") or found[0].get("baseSeverity") or "").lower()
            return float(data["baseScore"]), severity if severity in SEVERITIES else "info", str(data.get("vectorString", ""))
    return None, "", ""


def _products(cve: dict) -> list[str]:
    names = {}
    for configuration in cve.get("configurations") or []:
        for node in configuration.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                parts = str(match.get("criteria", "")).split(":")
                if match.get("vulnerable") and len(parts) > 4:
                    names[f"{parts[3]} {parts[4]}".replace("_", " ").replace("\\", "")] = None
    return list(names)[:6]


def _normalize(cve: dict) -> dict:
    texts = {d.get("lang"): str(d.get("value", "")) for d in cve.get("descriptions") or []}
    score, severity, vector = _score(cve.get("metrics") or {})
    official = {"Vendor Advisory": 0, "Patch": 1, "Mitigation": 1}
    links = sorted(cve.get("references") or [], key=lambda r: min([official.get(t, 9) for t in r.get("tags") or []], default=9))
    urls = [str(r.get("url", "")) for r in links]
    return {"id": str(cve["id"]), "title": str(cve.get("cisaVulnerabilityName") or ""),
            "description": texts.get("es") or texts.get("en") or "", "published": str(cve.get("published", ""))[:10],
            "score": score, "severity": severity, "vector": vector, "products": _products(cve),
            "references": list(dict.fromkeys(u for u in urls if urlsplit(u).scheme in ("http", "https")))[:6], "kev": None}


# ── What is kept on disk: exploited vulnerabilities and the test index ───────


def _download_kev() -> dict:
    with ThreadPoolExecutor(2) as pool:
        listed, scored = pool.submit(_json, KEV), pool.submit(_json, NVD, {"hasKev": "", "resultsPerPage": "2000"})
        catalog = listed.result()
        try:
            details = {item["cve"]["id"]: _normalize(item["cve"]) for item in scored.result()["vulnerabilities"]}
        except FeedError:
            details = {}  # CISA's own list is still useful without scores
    entries = {}
    for item in catalog.get("vulnerabilities") or []:
        identifier = str(item.get("cveID", ""))
        if not CVE_ID.fullmatch(identifier):
            continue
        entry = details.get(identifier) or {
            "id": identifier, "title": "", "description": str(item.get("shortDescription", "")), "published": "", "score": None,
            "severity": "", "vector": "", "products": [], "references": []}
        entry["title"] = str(item.get("vulnerabilityName") or entry["title"])
        entry["products"] = list(dict.fromkeys([f"{item.get('vendorProject', '')} {item.get('product', '')}".strip(), *entry["products"]]))[:6]
        entry["kev"] = {"added": str(item.get("dateAdded", "")), "action": str(item.get("requiredAction", "")),
                        "ransomware": item.get("knownRansomwareCampaignUse") == "Known"}
        entries[identifier] = entry
    if not entries:
        raise FeedError("La lista de CISA llegó vacía.")
    return entries


def _download_templates() -> dict:
    found = {}
    for line in _get(TEMPLATES).decode("utf-8", "replace").splitlines():
        try:
            item = json.loads(line)
            identifier, path = item["ID"], item["file_path"]
        except (ValueError, KeyError, TypeError):
            continue
        if CVE_ID.fullmatch(str(identifier)) and re.fullmatch(r"[a-z]+/cves/[\w./-]+\.yaml", str(path)) and ".." not in path:
            found[identifier] = path
    if not found:
        raise FeedError("El índice de plantillas de Nuclei llegó vacío.")
    return found


_STORED = {"kev": _download_kev, "templates": _download_templates}


def _saved(name: str) -> tuple[dict, float]:
    """``(data, time)`` of what was obtained before, without connecting; empty if nothing was."""
    path = rt.get_results_root() / "cves" / f"{name}.json"
    key = (name, str(path))
    if key not in _MEMORY:
        try:
            saved = json.loads(path.read_text(encoding="utf-8"))
            _MEMORY.setdefault(key, (dict(saved["data"]), float(saved["time"])))
        except (OSError, ValueError, KeyError, TypeError):
            _MEMORY.setdefault(key, ({}, 0.0))
    return _MEMORY[key]


def _stored(name: str, refresh: bool = False) -> tuple[dict, float, str]:
    """``(data, time, problem)``. Old data is better than none without a connection."""
    path = rt.get_results_root() / "cves" / f"{name}.json"
    key = (name, str(path))
    with _LOCKS[name]:
        data, saved_at = _saved(name)
        if data and not refresh:
            if time.time() - saved_at < _MAX_AGE:
                return data, saved_at, ""
            if time.time() - _FAILED.get(key, (0, ""))[0] < _RETRY:
                return data, saved_at, _FAILED[key][1]
        try:
            data = _STORED[name]()
        except FeedError as exc:
            if not data:
                raise
            _FAILED[key] = (time.time(), str(exc))
            return data, saved_at, str(exc)
        _MEMORY[key] = (data, time.time())
        private_directory(path.parent)
        atomic_write(path, json.dumps({"time": _MEMORY[key][1], "data": data}, ensure_ascii=False))
        return data, _MEMORY[key][1], ""


# ── Tests available for a CVE ────────────────────────────────────────────────


@lru_cache(maxsize=1)
def _nmap_scripts() -> dict[str, list[tuple[str, bool]]]:
    """CVE -> installed scripts that check it, and whether each is intrusive.

    Scripts that exploit or crash the service are left out.
    """
    folders = [Path("/usr/share/nmap/scripts"), Path("/usr/local/share/nmap/scripts")]
    program = shutil.which("nmap")
    if program:
        folders.append(Path(program).resolve().parent / "scripts")
    found: dict[str, list[tuple[str, bool]]] = {}
    for script in sorted(next((f for f in folders if f.is_dir()), Path("/nonexistent")).glob("*.nse")):
        try:
            text = script.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        categories = re.search(r"(?m)^categories\s*=\s*\{([^}]*)\}", text)
        if not categories or '"vuln"' not in categories[1] or re.search(r'"(?:exploit|dos)"', categories[1]):
            continue
        for year, number in set(re.findall(r"(?i)CVE[-:_]?(\d{4})-(\d{4,19})", script.stem + " " + text)):
            found.setdefault(f"CVE-{year}-{number}", []).append((script.stem, '"intrusive"' in categories[1]))
    return found


def _template_tags(template: str) -> set[str] | None:
    """Tags of an installed Nuclei template; None when it is not installed."""
    for folder in ("nuclei-templates", ".local/nuclei-templates"):
        try:
            text = (Path.home() / folder / template).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        tags = re.search(r"(?m)^\s*tags:\s*(.+)$", text)
        return {tag.strip() for tag in tags[1].split(",")} if tags else set()
    return None


def _tests(identifier: str, templates: dict) -> list[dict]:
    path, found = templates.get(identifier), []
    if path:
        tags = _template_tags(path)
        if not tags or "dos" not in tags:  # those are never launched
            found = [{"tool": "nuclei", "name": identifier, "intrusive": None if tags is None else "intrusive" in tags}]
    return found + [{"tool": "nmap", "name": name, "intrusive": intrusive}
                     for name, intrusive in _nmap_scripts().get(identifier, [])]


# ── Searching ────────────────────────────────────────────────────────────────


@lru_cache(maxsize=512)
def _epss(identifiers: tuple[str, ...], _day: str) -> dict[str, float]:
    data = _json(EPSS, {"cve": ",".join(identifiers)}).get("data") or []
    return {item["cve"]: float(item["epss"]) for item in data}


def _nvd_params(query: str, severity: str, days: int, period: int) -> dict:
    params = {"noRejected": ""}
    if query:
        params["keywordSearch"] = query
    if severity:
        params["cvssV3Severity"] = severity.upper()
    if days:
        now = datetime.fromtimestamp(period * _PERIOD, timezone.utc)
        params["pubStartDate"] = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        params["pubEndDate"] = now.strftime("%Y-%m-%dT%H:%M:%S.000Z")
    return params


@lru_cache(maxsize=128)
def _nvd_total(query: str, severity: str, days: int, period: int) -> int:
    return int(_json(NVD, _nvd_params(query, severity, days, period) | {"resultsPerPage": "1"})["totalResults"])


@lru_cache(maxsize=128)
def _search_nvd(query: str, severity: str, days: int, page: int, period: int) -> tuple[int, tuple]:
    """One page, newest first. NVD answers oldest first, so pages are taken from the end."""
    if CVE_ID.fullmatch(query.upper()):
        found = [_normalize(item["cve"]) for item in _json(NVD, {"cveId": query.upper()})["vulnerabilities"]]
        return len(found), tuple(found) if page == 0 else ()
    total = _nvd_total(query, severity, days, period)
    end = total - page * PAGE
    if end <= 0:
        return total, ()
    start = max(0, end - PAGE)
    data = _json(NVD, _nvd_params(query, severity, days, period) | {"startIndex": str(start), "resultsPerPage": str(end - start)})
    found = [_normalize(item["cve"]) for item in data["vulnerabilities"]]
    return total, tuple(sorted(found, key=_newest, reverse=True))


def _newest(entry: dict) -> tuple:
    """Sorting key: date of publication and, on the same day, number of the CVE.

    One that NVD has not described yet takes the day CISA added it, so the newest are not left at the end.
    """
    identifier = entry["id"]
    return entry["published"] or (entry["kev"] or {}).get("added", ""), identifier[:8], len(identifier), identifier


def _matches(entry: dict, words: list[str]) -> bool:
    text = " ".join([entry["id"], entry["title"], entry["description"], *entry["products"]]).lower()
    return all(word in text for word in words)


def search(source: str = "kev", query: str = "", severity: str = "", days: int = 0, testable: bool = False,
           page: int = 0, refresh: bool = False) -> dict:
    """A page of vulnerabilities, last published first. ``source``: ``kev`` (known exploited) or ``nvd`` (all).

    ``days`` counts from the publication or, in ``kev``, from the day CISA added them.
    """
    query = " ".join(query.split())
    if source not in ("kev", "nvd") or severity not in ("", *SEVERITIES) or len(query) > 100 or not query.isprintable():
        raise ValueError("Búsqueda no válida")
    if days not in (0, 7, 30, 90) or not 0 <= page <= 10000:
        raise ValueError("Búsqueda no válida")
    if source == "nvd" and testable:
        raise ValueError("Ese filtro solo está disponible en las explotadas")
    if source == "nvd" and not query and not days:
        raise ValueError("Escribe un producto o un CVE, o elige un periodo")
    problems = []

    def stored(name: str) -> tuple[dict, float]:
        try:
            data, saved_at, problem = _stored(name, refresh)
        except FeedError as exc:
            if name == source:
                raise
            data, saved_at, problem = {}, 0.0, str(exc)
        if problem:
            problems.append(problem)
        return data, saved_at

    with ThreadPoolExecutor(2) as pool:
        wanted_kev, wanted_templates = pool.submit(stored, "kev"), pool.submit(stored, "templates")
        (exploited, updated), (templates, _) = wanted_kev.result(), wanted_templates.result()
    if source == "kev":
        since = (datetime.now(timezone.utc) - timedelta(days=days)).date().isoformat() if days else ""
        words = query.lower().split()
        found = [e for e in exploited.values() if _matches(e, words) and (not severity or e["severity"] == severity)
                 and e["kev"]["added"] >= since and (not testable or _has_test(e["id"], templates))]
        found.sort(key=_newest, reverse=True)
        total, shown = len(found), found[page * PAGE:(page + 1) * PAGE]
    else:
        total, shown = _search_nvd(query, severity, days, page, int(time.time() // _PERIOD))
        # CISA names the main product; NVD also lists everything that includes it.
        shown = [e | {k: exploited[e["id"]][k] for k in ("title", "products", "kev")} if e["id"] in exploited else e for e in shown]
    likelihood = {}
    if shown:
        try:
            likelihood = _epss(tuple(sorted(e["id"] for e in shown)), datetime.now(timezone.utc).date().isoformat())
        except (FeedError, KeyError, TypeError, ValueError):
            problems.append("No se pudo consultar la probabilidad de explotación (EPSS).")
    return {"total": total, "page": page, "pages": -(-total // PAGE), "updated": updated or None,
            "problems": list(dict.fromkeys(problems)),
            "items": [e | {"epss": likelihood.get(e["id"]), "tests": _tests(e["id"], templates)} for e in shown]}


def latest(count: int = 5) -> dict | None:
    """The last exploited vulnerabilities with a test, from the list obtained before: it never connects."""
    (exploited, updated), (templates, _) = _saved("kev"), _saved("templates")
    if not exploited:
        return None
    since = (datetime.now(timezone.utc) - timedelta(days=30)).date().isoformat()
    newest = sorted(exploited.values(), key=lambda e: (e["kev"]["added"], e["id"]), reverse=True)
    items = []
    for entry in newest:
        if len(items) == count:
            break
        if tests := _has_test(entry["id"], templates) and _tests(entry["id"], templates):
            items.append(entry | {"epss": None, "tests": tests})
    return {"updated": updated, "recent": sum(e["kev"]["added"] >= since for e in newest), "items": items}


def _has_test(identifier: str, templates: dict) -> bool:
    return identifier in templates or identifier in _nmap_scripts()
