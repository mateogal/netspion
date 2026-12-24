# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Client-facing report of a project, as one self-contained HTML document.

It is laid out for A4 so the browser's "Print > Save as PDF" gives the file to
deliver. Only what the operator selected is included, everything shown comes
from the project or from task logs, and gaps are listed by :func:`pending`
instead of being filled with invented text.
"""

from __future__ import annotations

import re
from datetime import date, datetime
from html import escape
from pathlib import Path

from utils import evidence, projects, run_task as rt

SEVERITY = {  # key -> (label, colour, text on that colour)
    "critical": ("Crítica", "#a3171f", "#ffffff"), "high": ("Alta", "#dc3c3d", "#ffffff"),
    "medium": ("Media", "#f18a59", "#0b0b0b"), "low": ("Baja", "#fbb315", "#0b0b0b"),
    "info": ("Informativa", "#5b6b7b", "#ffffff"),
}
SEVERITY_MEANING = {
    "critical": ("9,0 – 10,0", "Compromiso grave y directo. Corregir de inmediato."),
    "high": ("7,0 – 8,9", "Impacto importante. Corregir con prioridad."),
    "medium": ("4,0 – 6,9", "Impacto moderado o que requiere condiciones previas. Planificar su corrección."),
    "low": ("0,1 – 3,9", "Impacto limitado. Corregir dentro del mantenimiento habitual."),
    "info": ("0,0", "Observación sin riesgo directo."),
}
STATE = {"open": "Abierto", "fixed": "Corregido", "accepted": "Riesgo aceptado"}
_STATUS = {"completed": "Completada", "failed": "Finalizada con error", "terminated": "Detenida",
           "running": "En ejecución", "unknown": "Estado desconocido"}

_CSS = """
@page{size:A4;margin:20mm 18mm 18mm;@bottom-left{content:CLASSIFICATION;font:8pt system-ui,sans-serif;color:#666}
@bottom-right{content:counter(page) " / " counter(pages);font:8pt system-ui,sans-serif;color:#666}}
@page:first{@bottom-left{content:""}@bottom-right{content:""}}
*{box-sizing:border-box}
body{font:10.5pt/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;color:#191919;background:#fff;max-width:182mm;
margin:0 auto;padding:12mm 4mm;-webkit-print-color-adjust:exact;print-color-adjust:exact}
h1,h2,h3,h4{line-height:1.25;break-after:avoid;color:#12263a}
h2{font-size:17pt;margin:0 0 5mm;padding-bottom:2mm;border-bottom:2px solid #12263a}
h3{font-size:12.5pt;margin:7mm 0 2mm}h4{font-size:10.5pt;margin:4mm 0 1mm}
p{margin:0 0 3mm;overflow-wrap:anywhere}ul{margin:0 0 3mm;padding-left:6mm}li{overflow-wrap:anywhere}
a{color:#1d5fa8;text-decoration:none}
section{margin-top:14mm}
table{width:100%;border-collapse:collapse;margin:2mm 0 5mm;font-size:9.5pt}
th,td{text-align:left;vertical-align:top;padding:1.8mm 2.2mm;border-bottom:1px solid #dcdfe3;overflow-wrap:anywhere}
th{background:#f1f3f6;color:#12263a}thead{display:table-header-group}tr{break-inside:avoid}
.facts th{width:42mm}
.cover{min-height:235mm;display:flex;flex-direction:column;justify-content:space-between;break-after:page}
.cover .kind{font-size:11pt;letter-spacing:.04em;color:#4a5a6a;margin:0 0 4mm}
.cover h1{font-size:30pt;margin:0 0 4mm;overflow-wrap:anywhere}.cover .client{font-size:16pt;margin:0}
.cover .top{border-top:5px solid #12263a;padding-top:8mm;font-weight:600}
.badge{display:inline-block;padding:.4mm 2.4mm;border-radius:1mm;font-size:9pt;font-weight:600;white-space:nowrap}
.counts{display:flex;gap:3mm;margin:4mm 0 6mm;padding:0;list-style:none}
.counts li{flex:1;border:1px solid #dcdfe3;border-top:4px solid;border-radius:1mm;padding:2.5mm 3mm}
.counts b{display:block;font-size:20pt;line-height:1.1}
.finding{border-top:1px solid #dcdfe3;padding-top:5mm;margin-top:8mm}.finding h3{margin-top:0}
.finding:first-of-type{border-top:0;padding-top:0;margin-top:0}p:has(+table){break-after:avoid}
code,pre{font-family:ui-monospace,Consolas,"DejaVu Sans Mono",monospace;font-size:8.3pt}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f6f7f9;border:1px solid #dcdfe3;border-radius:1mm;
padding:3mm;margin:1mm 0 3mm;line-height:1.4;box-decoration-break:clone;-webkit-box-decoration-break:clone}
.muted{color:#5a6470;font-size:9pt}.toc{list-style:none;padding:0}.toc li{padding:1.2mm 0;border-bottom:1px dotted #c2c7cd}
@media print{body{padding:0;max-width:none}.page{break-before:page}section{margin-top:0;padding-top:0}
section+section:not(.page){margin-top:12mm}}
"""


def _rich(text: str) -> str:
    """Paragraphs and '- ' lists from plain text; everything is escaped."""
    parts = []
    for block in re.split(r"\n\s*\n", text.strip()):
        bullets: list[str] = []
        plain: list[str] = []

        def flush() -> None:
            if plain:
                parts.append("<p>" + "<br>".join(map(escape, plain)) + "</p>")
                plain.clear()
            if bullets:
                parts.append("<ul>" + "".join(f"<li>{escape(b)}</li>" for b in bullets) + "</ul>")
                bullets.clear()

        for line in block.splitlines():
            item = re.match(r"\s*[-*•]\s+(.*)", line)
            if (item and plain) or (not item and bullets):
                flush()
            (bullets if item else plain).append(item.group(1) if item else line)
        flush()
    return "".join(parts)


def _table(head: list[str], rows: list[list[str]]) -> str:
    """Rows hold HTML that is already escaped."""
    return ("<table><thead><tr>" + "".join(f"<th>{escape(h)}</th>" for h in head) + "</tr></thead><tbody>"
            + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows) + "</tbody></table>")


def _facts(rows: list[tuple[str, str]]) -> str:
    return ('<table class="facts"><tbody>' + "".join(
        f"<tr><th>{escape(k)}</th><td>{v}</td></tr>" for k, v in rows if v) + "</tbody></table>")


def _badge(severity: str) -> str:
    label, colour, ink = SEVERITY[severity]
    return f'<span class="badge" style="background:{colour};color:{ink}">{label}</span>'


def _day(value: str) -> str:
    try:
        return date.fromisoformat(value).strftime("%d/%m/%Y")
    except ValueError:
        return ""


def _moment(value: str | None) -> str:
    try:
        return datetime.fromisoformat(value or "").strftime("%d/%m/%Y %H:%M:%S %Z").strip()
    except ValueError:
        return "—"


def _score(finding: dict) -> str:
    return "—" if finding["cvss_score"] is None else f"{finding['cvss_score']:.1f}".replace(".", ",")


def _mask(text: str, secrets: list[str]) -> str:
    for secret in sorted(secrets, key=len, reverse=True):
        text = text.replace(secret, "[oculto]")
    return text


def ordered_findings(project: dict) -> list[dict]:
    return sorted(project["findings"], key=lambda f: (projects.SEVERITIES.index(f["severity"]),
                                                     -(f["cvss_score"] or 0)))


def _selected(project: dict) -> list[tuple[dict, rt.ProcessRecord | None]]:
    records = {r.task_id: r for r in projects.tasks(project["id"])}
    return [(item, records.get(item["task_id"])) for item in project["evidence"]]


def pending(project: dict) -> list[str]:
    """What is still missing before the report can be delivered."""
    details, notes = project["details"], []
    for key, label in (("tester", "el nombre del auditor"), ("executive_summary", "el resumen ejecutivo"),
                       ("methodology", "la metodología"), ("ended_on", "la fecha de fin")):
        if not details[key]:
            notes.append(f"Falta {label}.")
    if projects.get_scope(project["id"])["problem"] and not projects.scope_path(project["id"]).exists():
        notes.append("Falta definir el alcance.")
    if not project["findings"]:
        notes.append("No hay hallazgos: el informe dirá que no se registraron.")
    for finding in project["findings"]:
        missing = [label for key, label in (("affected", "activos afectados"), ("description", "descripción"),
                                            ("impact", "impacto"), ("remediation", "recomendación"),
                                            ("evidence", "evidencias")) if not finding[key]]
        if missing:
            notes.append(f"Hallazgo «{finding['title']}»: falta {', '.join(missing)}.")
    for item, record in _selected(project):
        name = item["title"] or item["task_id"]
        if record is None:
            notes.append(f"Evidencia «{name}»: la tarea ya no está registrada.")
            continue
        read = evidence.read_lines(record.public_dict(), item["stream"], item["first"], item["last"],
                                   rt.get_results_root())
        if not read or not any(line.strip() for line in read[0]):
            notes.append(f"Evidencia «{name}»: las líneas elegidas están vacías.")
        if record.status == "running":
            notes.append(f"Evidencia «{name}»: la tarea sigue en ejecución.")
    return notes


def command_line(record: rt.ProcessRecord) -> str:
    """Redacted command without the operator's local results path."""
    folder = str(Path(record.stdout_path).parent)
    return rt.format_command([part.replace(folder + "/", "").replace(folder + "\\", "") for part in record.command])


def _evidence_block(number: int, item: dict, record: rt.ProcessRecord | None) -> str:
    title = item["title"] or (Path(record.command[0]).name if record else item["task_id"])
    out = [f'<article id="e{number}"><h3>E-{number:02d}. {escape(title)}</h3>']
    if item["note"]:
        out.append(_rich(_mask(item["note"], item["mask"])))
    if record is None:
        return "".join(out) + "<p>El registro de esta ejecución ya no está disponible.</p></article>"
    status = _STATUS[record.status]
    if record.status == "failed" and record.returncode is not None:
        status += f" (código {record.returncode})"
    out.append(_facts([("Comando", f"<code>{escape(_mask(command_line(record), item['mask']))}</code>"),
                       ("Inicio", _moment(record.started_at)), ("Fin", _moment(record.ended_at)),
                       ("Resultado", status)]))
    read = evidence.read_lines(record.public_dict(), item["stream"], item["first"], item["last"], rt.get_results_root())
    lines = read[0] if read else []
    if any(line.strip() for line in lines):
        partial = item["first"] > 1 or read[1]
        out.append(f"<pre>{escape(_mask(chr(10).join(lines), item['mask']))}</pre>")
        if partial:
            out.append(f'<p class="muted">Extracto: líneas {item["first"]} a {item["first"] + len(lines) - 1} '
                       "de la salida original.</p>")
    else:
        out.append('<p class="muted">La herramienta no produjo salida en el fragmento seleccionado.</p>')
    return "".join(out) + "</article>"


def _finding_block(number: int, finding: dict, evidence_numbers: dict[str, int]) -> str:
    references = [line.strip() for line in finding["references"].splitlines() if line.strip()]
    links = ", ".join(f'<a href="#e{n}">E-{n:02d}</a>'
                      for n in sorted(evidence_numbers[i] for i in finding["evidence"] if i in evidence_numbers))
    out = [f'<article class="finding" id="h{number}"><h3>H-{number:02d}. {escape(finding["title"])}</h3>',
           _facts([("Severidad", _badge(finding["severity"])),
                   ("CVSS v3.1", f'{_score(finding)} <code>{escape(finding["cvss_vector"])}</code>'
                    if finding["cvss_vector"] else ""),
                   ("Estado", STATE[finding["status"]]),
                   ("Activos afectados", "<br>".join(map(escape, finding["affected"].splitlines()))),
                   ("Evidencias", links)])]
    for key, label in (("description", "Descripción"), ("impact", "Impacto"), ("remediation", "Recomendación")):
        if finding[key]:
            out.append(f"<h4>{label}</h4>{_rich(finding[key])}")
    if references:
        out.append("<h4>Referencias</h4><ul>" + "".join(f"<li>{escape(r)}</li>" for r in references) + "</ul>")
    return "".join(out) + "</article>"


def build(project_id: str) -> str:
    project = projects.load(project_id)
    details, scope = project["details"], projects.get_scope(project_id)
    findings, selected = ordered_findings(project), _selected(project)
    numbers = {item["task_id"]: n for n, (item, _) in enumerate(selected, 1)}
    counts = {s: sum(f["severity"] == s for f in findings) for s in projects.SEVERITIES}
    period = " – ".join(dict.fromkeys(filter(None, (_day(details["started_on"]), _day(details["ended_on"])))))
    sections: list[tuple[str, str]] = []

    summary = _rich(details["executive_summary"])
    total = len(findings)
    summary += ("<p>Se registró 1 hallazgo:</p>" if total == 1 else
                f"<p>Se registraron {total} hallazgos, distribuidos por severidad de la siguiente forma:</p>" if total else
                "<p>No se registraron hallazgos durante las pruebas realizadas.</p>")
    if total:
        summary += '<ul class="counts">' + "".join(
            f'<li style="border-top-color:{SEVERITY[s][1]}"><b>{counts[s]}</b>{SEVERITY[s][0]}</li>'
            for s in projects.SEVERITIES) + "</ul>"
        summary += _table(["ID", "Hallazgo", "Severidad", "CVSS", "Estado"], [
            [f'<a href="#h{n}">H-{n:02d}</a>', escape(f["title"]), _badge(f["severity"]), _score(f), STATE[f["status"]]]
            for n, f in enumerate(findings, 1)])
    sections.append(("Resumen ejecutivo", summary))

    items = lambda values: "<br>".join(f"<code>{escape(v)}</code>" for v in values)  # noqa: E731
    body = _facts([("Período", period), ("Redes y direcciones", items(scope["targets"])),
                   ("Dominios", items(scope["domains"])), ("Redes inalámbricas", items(scope["bssids"]))])
    if details["limitations"]:
        body += "<h3>Limitaciones</h3>" + _rich(details["limitations"])
    sections.append(("Alcance", body))

    body = _rich(details["methodology"]) + "<h3>Clasificación de severidad</h3>"
    body += "<p>La severidad se expresa según las bandas de CVSS v3.1. Cuando un hallazgo no incluye vector, "
    body += "la asignó el equipo auditor según su criterio.</p>"
    body += _table(["Severidad", "CVSS v3.1", "Significado"],
                   [[_badge(s), *map(escape, SEVERITY_MEANING[s])] for s in projects.SEVERITIES])
    sections.append(("Metodología", body))

    if findings:
        sections.append(("Hallazgos", "".join(_finding_block(n, f, numbers) for n, f in enumerate(findings, 1))))
    if details["conclusion"]:
        sections.append(("Conclusiones", _rich(details["conclusion"])))
    if selected:
        rows = [[f'<a href="#e{n}">E-{n:02d}</a>', escape(item["title"] or Path(r.command[0]).name if r else item["title"]),
                 f"<code>{escape(Path(r.command[0]).name)}</code>" if r else "—", _moment(r.started_at) if r else "—",
                 _STATUS[r.status] if r else "—"] for n, (item, r) in enumerate(selected, 1)]
        sections.append(("Pruebas realizadas", "<p>Ejecuciones seleccionadas como respaldo de este informe.</p>"
                         + _table(["ID", "Prueba", "Herramienta", "Inicio", "Resultado"], rows)))
        sections.append(("Anexo: evidencias", "".join(
            _evidence_block(n, item, r) for n, (item, r) in enumerate(selected, 1))))

    # Escaped as a CSS string: any character outside [A-Za-z0-9] becomes \HEX.
    label = '"' + "".join(c if c.isascii() and c.isalnum() else f"\\{ord(c):x} "
                          for c in details["classification"].replace("\n", " ")) + '"'
    title = f"{details['name']} – {details['client']}"
    toc = "".join(f'<li><a href="#s{n}">{n}. {escape(name)}</a></li>' for n, (name, _) in enumerate(sections, 1))
    content = "".join(
        f'<section id="s{n}"{" class=page" if n == 1 or name in ("Hallazgos", "Anexo: evidencias") else ""}>'
        f"<h2>{n}. {escape(name)}</h2>{body}</section>" for n, (name, body) in enumerate(sections, 1))
    cover_facts = _facts([("Cliente", escape(details["client"])), ("Período", period),
                          ("Empresa auditora", escape(details["company"])), ("Auditor", escape(details["tester"])),
                          ("Contacto", escape(details["contact"])), ("Versión", escape(details["version"])),
                          ("Fecha de emisión", date.today().strftime("%d/%m/%Y")),
                          ("Clasificación", escape(details["classification"]))])
    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{escape(title)}</title><style>{_CSS.replace("CLASSIFICATION", label)}</style></head><body>
<header class="cover"><div class="top">{escape(details["company"] or details["tester"])}</div>
<div><p class="kind">Informe de prueba de intrusión</p><h1>{escape(details["name"])}</h1>
<p class="client">{escape(details["client"])}</p></div>{cover_facts}</header>
<nav><h2>Contenido</h2><ol class="toc">{toc}</ol></nav>
{content}
</body></html>
"""
