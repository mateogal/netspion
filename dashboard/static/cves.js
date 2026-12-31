// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"use strict";
// Published vulnerabilities (NVD, CISA, EPSS) and their tests against the client. On their own
// page there is no open project, and it is chosen when testing.

const CVE_SOURCES = { kev: "Explotadas (CISA)", nvd: "Todas (NVD)" };
const cveDays = (word) => ({ 0: "Cualquier fecha", 7: word + " en 7 días", 30: word + " en 30 días", 90: word + " en 90 días" });
const cve = { source: "kev", query: "", severity: "", days: "0", testable: false, page: 0, data: null, error: "", turn: 0, delay: 0,
  picked: new Map() }; // chosen for the open project

const cveBadge = (v) => v.severity ? h("span", { class: "badge sev-" + v.severity }, SEVERITY[v.severity] + (v.score === null ? "" : " " + v.score.toFixed(1)))
  : h("span", { class: "badge" }, "Sin puntuar");
const percentOf = (epss) => epss < 0.001 ? "menos de 0,1 %" : epss > 0.999 ? "más de 99,9 %" : (epss * 100).toLocaleString("es", { maximumFractionDigits: 1 }) + " %";
const cveDay = (day) => /^\d{4}-\d\d-\d\d$/.test(day || "") ? dayOf(day + "T12:00:00") : "";
const cveDates = (v) => [cveDay(v.published) ? "Publicada " + cveDay(v.published) : "Sin fecha de publicación", cveDay(v.kev?.added) && "Añadida por CISA " + cveDay(v.kev.added)].filter(Boolean).join(" · ");
const cveTools = (v) => [...new Set(v.tests.map((t) => t.tool))].map((tool) => tool === "nuclei" ? "Nuclei" : "Nmap");
const cveStep = (action) => catalog.phases.flatMap((p) => p.steps).find((s) => s.action === action);

const renderPublished = () => fill($("main"), topbar(), h("div", { class: "head" }, h("h1", {}, "Vulnerabilidades publicadas")),
  h("p", { class: "muted" }, "De fuentes oficiales. Marca las que quieras y pruébalas contra un cliente."), renderCves());

function renderCves() {
  const list = h("div", { id: "cves" }), picked = h("div", { id: "cve-picked" }), problem = project && project.scope.problem;
  const search = searchBox("Producto, fabricante o CVE", cve.query, (value) => {
    cve.query = value;
    clearTimeout(cve.delay);
    // The CISA list is local; NVD limits the requests, so there it waits for Enter.
    if (cve.source === "kev") cve.delay = setTimeout(() => loadCves({ page: 0 }), 300);
  });
  const select = (key, label, items) => h("select", { "aria-label": label, value: cve[key], onchange: (event) => loadCves({ [key]: event.target.value, page: 0 }) }, options(items));
  const only = h("input", { type: "checkbox", onchange: () => loadCves({ testable: only.checked, page: 0 }) });
  only.checked = cve.testable;
  const nodes = [
    problem && h("div", { class: "notice" }, icon("alert"), h("div", { class: "grow" }, h("strong", {}, "Puedes consultar, pero no probar. "), problem),
      h("button", { type: "button", onclick: () => go("setup") }, "Definir alcance")),
    chips("Fuente", Object.fromEntries(Object.entries(CVE_SOURCES).map(([key, label]) => [key, [label]])), cve.source, (source) => {
      Object.assign(cve, { source, testable: false, page: 0, data: null, error: "" });
      if (project) render(); else renderPublished();
    }),
    h("form", { class: "toolbar", onsubmit: act(() => { clearTimeout(cve.delay); return loadCves({ page: 0 }); }) }, search,
      select("severity", "Severidad", { "": "Toda severidad", critical: "Crítica", high: "Alta", medium: "Media", low: "Baja" }),
      select("days", cve.source === "kev" ? "Fecha en que CISA la añadió" : "Fecha de publicación", cveDays(cve.source === "kev" ? "Añadidas" : "Publicadas")), h("button", {}, "Buscar"),
      cve.source === "kev" && h("label", { class: "row small" }, only, h("span", {}, "Solo con prueba disponible"))),
    list, picked];
  fillCves(list);
  fillPicked(picked);
  if (!cve.data && !cve.error && (cve.source === "kev" || cve.query || cve.days !== "0")) loadCves({});
  return nodes;
}

async function loadCves(changes, refresh) {
  Object.assign(cve, changes);
  const turn = ++cve.turn;
  if (cve.source === "nvd" && !cve.query.trim() && cve.days === "0") { Object.assign(cve, { data: null, error: "" }); return fillCves(); }
  const query = new URLSearchParams({ source: cve.source, q: cve.query, severity: cve.severity, days: cve.days, page: cve.page });
  if (cve.testable) query.set("testable", "1");
  if (refresh) query.set("refresh", "1");
  $("cves")?.setAttribute("aria-busy", "true");
  let data = null, error = "";
  try { data = await busy(() => api("cves?" + query)); } catch (problem) { error = problem.message; }
  if (turn !== cve.turn) return; // a newer search is on its way
  Object.assign(cve, { data, error });
  fillCves();
}

function fillCves(list = $("cves")) {
  if (!list) return;
  list.removeAttribute("aria-busy");
  const data = cve.data;
  if (cve.error) {
    return fill(list, h("section", { class: "panel" }, empty("alert", "No se pudieron obtener las vulnerabilidades", cve.error,
      h("button", { type: "button", onclick: act(() => loadCves({})) }, "Reintentar"))));
  }
  if (!data) {
    return fill(list, cve.source === "kev" || cve.query || cve.days !== "0" ? h("section", { class: "panel" }, skeleton(), h("p", { class: "muted small" }, "Consultando las fuentes oficiales. La primera vez tarda unos segundos."))
      : h("section", { class: "panel" }, empty("search", "Busca en el catálogo completo", "Escribe un producto (por ejemplo, el que detectó un escaneo) o un CVE y pulsa Buscar, o elige un periodo. Al NVD solo se envía lo que escribas aquí.")));
  }
  const move = (step) => act(async () => { await loadCves({ page: cve.page + step }); $("cves").scrollIntoView({ block: "start" }); });
  fill(list, data.problems.length > 0 && h("div", { class: "notice" }, icon("alert"), h("div", {}, data.problems.join(" "))),
    h("div", { class: "row small muted" }, h("span", { class: "grow" }, plural(data.total, "vulnerabilidad", "vulnerabilidades"), data.total > 1 && ", de la más nueva a la más vieja",
      data.updated && ` · Lista de CISA obtenida ${ago(data.updated * 1000)}`),
    h("button", { type: "button", class: "link", "data-key": "cve-refresh", onclick: act(() => loadCves({}, true)) }, "Actualizar")),
    data.items.length ? h("section", { class: "panel flush" }, data.items.map(cveRow))
      : h("section", { class: "panel" }, empty("search", "Ninguna vulnerabilidad coincide", cve.source === "kev" ? "Cambia la búsqueda, o mira en todas las publicadas (NVD)." : "Prueba con menos palabras, en inglés.")),
    data.pages > 1 && h("div", { class: "pager" }, h("button", { type: "button", "data-key": "cve-newer", disabled: data.page === 0, onclick: move(-1) }, "Más recientes"),
      h("span", { class: "small muted" }, `Página ${data.page + 1} de ${data.pages}`),
      h("button", { type: "button", "data-key": "cve-older", disabled: data.page + 1 >= data.pages, onclick: move(1) }, "Más antiguas")));
}

function cveRow(v) {
  const box = h("input", { type: "checkbox", "data-key": "pick-" + v.id, "aria-label": `Seleccionar ${v.id}`, disabled: !v.tests.length,
    title: v.tests.length ? null : "No hay una prueba automática para esta vulnerabilidad", onchange: () => {
      if (box.checked) cve.picked.set(v.id, v); else cve.picked.delete(v.id);
      fillPicked();
    } });
  box.checked = cve.picked.has(v.id);
  return h("div", { class: "result cve" }, box, h("button", { type: "button", class: "grow open", "data-key": "cve-" + v.id, onclick: () => openCve(v) },
    h("span", { class: "title" }, v.id, v.title && " · " + v.title), h("span", { class: "small cve-dates" }, cveDates(v)), h("span", { class: "muted small clip" }, v.description),
    cveTags(v)),
  h("span", { class: "muted small cve-score" }, cveBadge(v), h("br"), v.epss !== null && h("span", { title: "Probabilidad de que se explote en los próximos 30 días (EPSS)" }, "EPSS " + percentOf(v.epss))));
}

const cveTags = (v) => [v.kev && cve.source === "nvd" && h("span", { class: "tag bad" }, "Explotada"), v.kev?.ransomware && h("span", { class: "tag bad" }, "Usada en ransomware"),
  cveTools(v).map((tool) => h("span", { class: "tag good" }, "Prueba con " + tool))];

function fillPicked(box = $("cve-picked")) {
  if (!box) return;
  const chosen = [...cve.picked.values()];
  fill(box, chosen.length > 0 && h("div", { class: "picked" }, h("strong", {}, plural(chosen.length, "seleccionada", "seleccionadas")),
    h("span", { class: "muted small grow clip" }, chosen.map((v) => v.id).join(", ")),
    h("button", { type: "button", "data-key": "cve-none", onclick: () => { cve.picked.clear(); fillCves(); fillPicked(); } }, "Quitar"),
    testButton(chosen)));
}

const testButton = (chosen) => h("button", { type: "button", class: "primary", "data-key": "cve-test", disabled: Boolean(project && project.scope.problem),
  onclick: () => project ? testCves(chosen) : chooseClient(chosen) }, icon("play"), project ? "Probar contra el cliente" : "Probar contra un cliente…");

// Without an open project: only those whose scope allows launching something.
function chooseClient(chosen) {
  const able = state.projects.filter((p) => !p.archived && !p.scope.problem).sort(SORTS.recent[1]);
  const pick = h("select", { "data-ask": "no" }, able.map((p) => h("option", { value: p.id }, `${p.client} · ${p.name}`)));
  openDialog(h("h2", {}, "¿Contra qué cliente?"), h("p", { class: "muted" }, chosen.map((v) => v.id).join(", ")),
    able.length ? h("form", { onsubmit: (event) => {
      event.preventDefault();
      closeDialog();
      openProject(pick.value, "cves", () => {
        for (const v of chosen) cve.picked.set(v.id, v);
        fillCves();
        fillPicked();
        testCves(chosen);
      });
    } }, field("Proyecto con alcance vigente", pick), h("p", { class: "muted small" }, "En el paso siguiente eliges el objetivo y las pruebas. Todavía no se lanza nada."),
    h("div", { class: "row end" }, h("button", { type: "button", onclick: dismissDialog }, "Cancelar"), h("button", { class: "primary" }, "Continuar")))
      : [h("p", {}, "Ningún proyecto tiene un alcance vigente. Define primero qué autorizó el cliente en «Datos y alcance»."),
        h("div", { class: "row end" }, h("button", { type: "button", onclick: dismissDialog }, "Cancelar"), h("button", { type: "button", class: "primary", onclick: () => { closeDialog(); visit("#/projects"); } }, "Ver proyectos"))]);
  $("dialog").className = "narrow";
}

function openCve(v) {
  const fact = (label, value) => value && h("p", {}, h("strong", {}, label + ": "), value);
  const intrusive = v.tests.some((t) => t.intrusive);
  openDialog(h("h2", {}, v.title || v.id), h("div", { class: "cve-facts" }, h("strong", {}, v.id), cveBadge(v),
    v.epss !== null && h("span", { class: "tag" }, `EPSS ${percentOf(v.epss)}`), v.kev && h("span", { class: "tag bad" }, "Explotada"), v.kev?.ransomware && h("span", { class: "tag bad" }, "Usada en ransomware")),
  h("p", {}, v.description || "Sin descripción publicada."),
  fact("Productos", v.products.join(", ")), fact("Publicada", cveDay(v.published)),
  fact("Explotación confirmada por CISA", cveDay(v.kev?.added)), fact("Medida que pide CISA", v.kev?.action), fact("Vector", v.vector && h("code", {}, v.vector)),
  h("h3", {}, "Pruebas disponibles"),
  v.tests.length ? h("p", {}, v.tests.map((t) => t.tool === "nuclei" ? `Plantilla ${t.name} de Nuclei` : `Script ${t.name} de Nmap`).join(" · "), intrusive && h("span", { class: "bad small" }, " Alguna modifica algo en el objetivo."))
    : h("p", { class: "muted" }, "Ni Nuclei ni los scripts de Nmap tienen una comprobación para ella. Compara la versión instalada con la afectada."),
  h("h3", {}, "Referencias"), h("ul", {}, [`https://nvd.nist.gov/vuln/detail/${v.id}`, ...v.references].map((url) => h("li", {}, outside(url, url)))),
  h("div", { class: "row end" }, h("button", { type: "button", onclick: dismissDialog }, "Cerrar"),
    project && h("button", { type: "button", onclick: () => { closeDialog(); editFinding(null, cveFinding(v)); } }, "Crear hallazgo"),
    v.tests.length > 0 && testButton([v])));
}

const cveFinding = (v) => ({ title: (v.title ? `${v.title} (${v.id})` : v.id).slice(0, 200), severity: v.severity || "medium",
  cvss_vector: v.vector.startsWith("CVSS:3.") ? v.vector : "", description: v.description,
  remediation: `Actualizar ${v.products[0] || "el producto afectado"} a una versión corregida por el fabricante o aplicar la mitigación que indique.`,
  references: [`https://nvd.nist.gov/vuln/detail/${v.id}`, ...v.references].join("\n") });

// One Nuclei run for all the chosen CVEs, and one Nmap run for each script.
function testCves(chosen) {
  const tests = chosen.flatMap((v) => v.tests), nuclei = tests.filter((t) => t.tool === "nuclei"), target = targetOf();
  const scripts = [...new Map(tests.filter((t) => t.tool === "nmap").map((t) => [t.name, t])).values()];
  const url = h("input", { value: target.url, autocomplete: "off", spellcheck: "false" }), network = h("input", { value: target.network, autocomplete: "off", spellcheck: "false" });
  const web = cveStep("nuclei_cve"), net = cveStep("nse_cve"), rows = [];
  const add = (step, label, count, intrusive, params) => {
    const box = h("input", { type: "checkbox", disabled: step.missing.length > 0 });
    box.checked = !step.missing.length && !intrusive;
    rows.push({ box, step, params, label: h("label", {}, box, h("span", {}, label, count && h("span", { class: "muted small" }, " " + count),
      intrusive && h("span", { class: "tag bad" }, "Modifica algo en el objetivo"), step.missing.length > 0 && h("span", { class: "bad small" }, ` Falta instalar: ${step.missing.join(", ")}`))) });
  };
  const ids = (list) => list.map((t) => t.name).join(",");
  const quiet = nuclei.filter((t) => !t.intrusive), harsh = nuclei.filter((t) => t.intrusive);
  if (quiet.length) add(web, "Nuclei contra la URL", ids(quiet).replaceAll(",", ", "), false, () => ({ url: url.value.trim(), cve: ids(quiet) }));
  if (harsh.length) add(web, "Nuclei contra la URL", ids(harsh).replaceAll(",", ", "), true, () => ({ url: url.value.trim(), cve: ids(harsh), intrusive: "Yes" }));
  for (const script of scripts) add(net, `Nmap ${script.name}`, "contra la IP o red", script.intrusive, () => ({ network: network.value.trim(), nse_script: script.name }));
  const picked = () => rows.filter((r) => r.box.checked).map((r) => ({ step: r.step, params: { ...paramsOf(r.step), ...r.params() } }));
  const one = () => {
    const items = picked();
    if (!items.length) throw new Error("Marca al menos una prueba.");
    Object.assign(target, { url: url.value.trim(), network: network.value.trim() });
    return items;
  };
  openDialog(h("h2", {}, "Probar contra el cliente"), h("p", { class: "muted" }, `${project.details.client} · ${project.details.name}. Solo se ejecuta si el objetivo está dentro del alcance autorizado.`),
    h("form", { onsubmit: act(async () => {
      const items = one().map(({ step, params }) => request(step, params));
      const plans = await Promise.all(items.map((item) => api(`projects/${project.id}/plan`, item)));
      const problems = [...new Set(plans.flatMap((p) => p.commands.map((c) => c.problem)).filter(Boolean))];
      if (problems.length) throw new Error(problems.join("; "));
      await post("queue", { items });
      cve.picked.clear();
      closeDialog();
      toast(items.length === 1 ? "1 prueba en marcha" : `${items.length} pruebas en marcha, tres a la vez como máximo`);
      go("tests");
    }) }, h("div", { class: "grid" }, nuclei.length > 0 && field("URL", url), scripts.length > 0 && field("IP o red", network)),
    h("div", { class: "checks" }, rows.map((r) => r.label)),
    h("p", { class: "muted small" }, "Que una prueba no encuentre nada no demuestra que el cliente esté a salvo: compara también la versión instalada.",
      nuclei.length > 0 && profileOf().values.callbacks !== "No" && " Nuclei usa un servidor externo para detectar fallos ciegos; se desactiva en Ajustar parámetros o con el perfil Sigiloso."),
    h("div", { class: "row end" }, h("button", { type: "button", onclick: dismissDialog }, "Cancelar"),
      h("button", { type: "button", onclick: act(() => {
        const items = one();
        if (items.length > 1) throw new Error("Para ajustar los parámetros, marca una sola prueba.");
        return configure(items[0].step, items[0].params);
      }) }, "Ajustar parámetros"), h("button", { class: "primary" }, "Ejecutar"))));
}
