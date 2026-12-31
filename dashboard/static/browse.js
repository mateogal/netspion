// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"use strict";
// Finding your way among clients and projects: side tree, list of projects and quick search.

// Pages outside a project, at #/name: title, icon, how to draw it and how to bring it up to date.
const PAGES = {
  home: ["Inicio", "home", () => renderHome(), () => loadOverview()],
  projects: ["Proyectos", "folder", () => renderProjects(), () => fillProjects()],
  cves: ["Vulnerabilidades", "shield", () => renderPublished(), () => {}],
};
let page = "home";

const FILTERS = {
  active: ["Activos", (p) => !p.archived],
  running: ["Con pruebas en marcha", (p) => p.running > 0],
  scope: ["Alcance por revisar", (p) => !p.archived && scopeState(p.scope).level !== "good"],
  archived: ["Archivados", (p) => p.archived],
};
const SORTS = {
  recent: ["Actividad reciente", (a, b) => b.last_activity.localeCompare(a.last_activity)],
  name: ["Nombre", (a, b) => a.name.localeCompare(b.name, "es")],
  severity: ["Gravedad de los hallazgos", (a, b) => weight(b) - weight(a) || SORTS.recent[1](a, b)],
};
const home = { query: "", filter: "active", sort: "recent", group: "client" };
const weight = (p) => Object.keys(SEVERITY).reduce((total, key, i) => total + (p.open[key] || 0) * 1000 ** (4 - i), 0);

// ── Summaries ───────────────────────────────────────────────────────────────

function scopeState(scope) {
  const days = scope.expires_at && Math.ceil((new Date(scope.expires_at) - Date.now()) / 86400000);
  if (!scope.expires_at) return { level: "warn", text: "Sin alcance", detail: scope.problem };
  if (days <= 0) return { level: "bad", text: "Alcance vencido", detail: `Venció el ${dayOf(scope.expires_at)}` };
  if (scope.problem) return { level: "bad", text: "Alcance no válido", detail: scope.problem };
  if (days <= 7) return { level: "warn", text: `Vence en ${plural(days, "día", "días")}`, detail: `Autorizado hasta el ${dayOf(scope.expires_at)}` };
  return { level: "good", text: "Alcance vigente", detail: `Autorizado hasta el ${dayOf(scope.expires_at)}` };
}
const pill = (level, text, detail) => h("span", { class: "pill " + level, title: detail },
  icon({ good: "check", warn: "clock", bad: "alert" }[level]), text);
const scopePill = (scope) => { const s = scopeState(scope); return pill(s.level, s.text, s.detail); };
const runningPill = (n) => n > 0 && h("span", { class: "pill run" }, spinner(), `${n} en marcha`);

const SEVERITY_MANY = { critical: ["crítica", "críticas"], high: ["alta", "altas"], medium: ["media", "medias"], low: ["baja", "bajas"], info: ["informativa", "informativas"] };
// The worst severity in full and how many less severe findings are open.
function severitySummary(open) {
  const found = Object.keys(SEVERITY).filter((key) => open[key]);
  if (!found.length) return null;
  const rest = found.slice(1).reduce((total, key) => total + open[key], 0);
  return h("span", { class: "worst", title: found.map((key) => plural(open[key], ...SEVERITY_MANY[key])).join(", ") },
    h("span", { class: "badge sev-" + found[0] }, plural(open[found[0]], ...SEVERITY_MANY[found[0]])), rest > 0 && h("span", { class: "muted small" }, `+${rest}`));
}
function openTotal(projects) {
  const open = {};
  for (const p of projects) for (const [key, n] of Object.entries(p.open)) open[key] = (open[key] || 0) + n;
  return open;
}

// "Acme", "ACME" and "acme " are the same client.
function byClient(projects) {
  const groups = new Map();
  for (const p of projects) {
    const key = plain(p.client);
    if (!groups.has(key)) groups.set(key, { key, name: p.client, projects: [] });
    groups.get(key).projects.push(p);
  }
  return [...groups.values()];
}
const alphabetical = (a, b) => a.name.localeCompare(b.name, "es");
const clientNames = () => byClient(state.projects).map((c) => c.name).sort((a, b) => a.localeCompare(b, "es"));

// The spelling already in use for a client, so its projects share one folder.
const knownClient = (name) => clientNames().find((n) => plain(n) === plain(name)) || name;

// Links inside the panel ask before losing unsaved text.
const link = (hash, props, ...children) => h("a", { href: hash, ...props,
  onclick: (event) => { if (leave()) document.body.classList.remove("side-open"); else event.preventDefault(); } }, children);
const visit = (hash) => { if (leave()) location.hash = hash; };
// Opens a section of a project and, once there, does something else.
const openProject = (id, key, then) => { if (leave()) { route.then = then; location.hash = `#/${id}/${key}`; } };

// ── Actions on projects and clients ─────────────────────────────────────────

async function reloadState() {
  state = await api("state");
  renderTree();
  if (!project) PAGES[page][2]();
}

// Several projects are changed one by one; the list is right even if one fails.
async function each(all, archiving, work) {
  if (archiving && all.some((p) => p.running)) throw new Error("Hay pruebas en marcha: espera a que terminen o detenlas antes.");
  try { for (const p of all) await work(p); } finally { await reloadState(); }
}

async function setArchived(all, archived) {
  await each(all, archived, async (p) => {
    await api(`projects/${p.id}/archive`, { archived });
    if (project && project.id === p.id) { project.archived = archived; render(); }
  });
  const what = all.length === 1 ? "Proyecto" : `${all.length} proyectos`, end = all.length === 1 ? "" : "s";
  toast(archived ? `${what} archivado${end}. Sus datos se conservan en «Archivados».` : `${what} activo${end} de nuevo`);
}

// What is deleted cannot be recovered, so with data inside the name must be typed.
function confirmDelete(name, all) {
  if (all.some((p) => p.running)) return toast("Hay pruebas en marcha: espera a que terminen o detenlas antes de eliminar.");
  const sum = (key) => all.reduce((n, p) => n + p[key], 0), folder = all.length > 1, active = all.filter((p) => !p.archived);
  const data = sum("tasks") + sum("findings") > 0 || folder;
  const button = h("button", { class: "danger", disabled: data }, "Eliminar para siempre");
  const typed = h("input", { "data-ask": "no", autocomplete: "off", spellcheck: "false", oninput: () => { button.disabled = plain(typed.value) !== plain(name); } });
  openDialog(h("h2", {}, `Eliminar «${name}»`),
    h("p", {}, `${folder ? `Se borran sus ${all.length} proyectos` : "Se borra el proyecto"} con ${plural(sum("tasks"), "prueba", "pruebas")}, ${plural(sum("findings"), "hallazgo", "hallazgos")}, `,
      "el alcance, los resultados y los informes guardados. ", h("strong", {}, "No se puede deshacer.")),
    folder && h("ul", { class: "small muted" }, all.map((p) => h("li", {}, p.name + (p.archived ? " (archivado)" : "")))),
    h("p", { class: "muted small" }, "Las pruebas de la consola que añadiste a mano no se borran: quedan sin asignar. ",
      data && h("button", { type: "button", class: "link", onclick: () => saveCopy(all, folder ? `la carpeta «${name}»` : `«${name}»`) }, "Guardar antes una copia")),
    h("form", { onsubmit: act(async () => {
      await each(all, false, async (p) => {
        await api(`projects/${p.id}/delete`, { confirm: p.id });
        if (project && project.id === p.id) { project = null; fill($("main"), topbar(), skeleton()); location.hash = "#/projects"; }
      }).finally(closeDialog);
      toast(folder ? "Carpeta eliminada" : "Proyecto eliminado");
    }) }, data && field(`Para confirmar, escribe: ${name}`, typed),
    h("div", { class: "row end" }, h("button", { type: "button", onclick: dismissDialog }, "Cancelar"),
      active.length > 0 && h("button", { type: "button", onclick: act(async () => { await setArchived(active, true); closeDialog(); }) }, icon("archive"), "Mejor archivar"), button)));
  $("dialog").className = "narrow";
  if (data) typed.focus();
}

// ── Copies of projects ──────────────────────────────────────────────────────

// A dialog whose work may take a while: shows that it is moving and what went wrong. If it was closed meanwhile,
// another one may be open now: here() tells whether it is still this one.
function slowForm(label, name, text, work, ...children) {
  const progress = h("div", { hidden: true, role: "status" }, bar(null, text), h("p", { class: "muted small" }, text));
  const problem = h("p", { class: "bad", role: "alert", hidden: true }), here = () => node.isConnected && $("dialog").open;
  const cancel = h("button", { type: "button", onclick: dismissDialog }, "Cancelar");
  const node = h("form", { onsubmit: act(async () => {
    progress.hidden = false;
    problem.hidden = cancel.disabled = true;
    try { await work(here); } catch (error) {
      if (!here()) throw error;
      problem.textContent = error.message;
      problem.hidden = false;
    } finally { progress.hidden = true; cancel.disabled = false; }
  }) }, children, progress, problem, h("div", { class: "row end" }, cancel, h("button", { class: "primary" }, icon(name), label)));
  return node;
}

function saveCopy(all, what) {
  if (project && unsaved() && all.some((p) => p.id === project.id)) return toast("Guarda antes lo que tienes a medias: la copia no lo incluiría.");
  const running = all.reduce((n, p) => n + p.running, 0), archived = all.filter((p) => p.archived).length;
  openDialog(h("h2", {}, `Guardar copia de ${what}`),
    h("p", {}, all.length > 1 && `${all.length} proyectos${archived ? `, ${plural(archived, "archivado", "archivados")}` : ""}. `,
      "Un archivo .zip con todo: datos, alcance, resultados, hallazgos e informes guardados. Puedes recuperarlo en este equipo o en otro."),
    running > 0 && h("p", {}, `Hay ${plural(running, "prueba", "pruebas")} en marcha: se guarda lo que hayan mostrado hasta ahora.`),
    h("div", { class: "notice" }, icon("alert"), h("div", {}, "No está cifrado y contiene información del cliente: guárdalo en un lugar seguro.")),
    slowForm("Guardar copia", "save", "Preparando la copia…", async (here) => {
      const copy = await api("copies", { projects: all.map((p) => p.id) });
      if (!here()) return; // nobody is waiting for it any more
      h("a", { href: "/api/copies/" + copy.key, download: copy.name }).click();
      closeDialog();
      toast(`Copia en tus descargas: ${copy.name} (${sizeOf(copy.size)})`);
    }));
  $("dialog").className = "narrow";
}

function restoreCopy() {
  const file = h("input", { type: "file", accept: ".zip,application/zip", required: true, "data-ask": "no" });
  openDialog(h("h2", {}, "Recuperar una copia"),
    h("p", {}, "Elige el archivo .zip que guardaste desde Netspion. No sobrescribe nada: si el proyecto ya está en este equipo, se recupera aparte."),
    slowForm("Recuperar", "restore", "Recuperando la copia…", async (here) => {
      const { projects } = await api("restore", file.files[0]);
      await reloadState();
      if (here()) showRecovered(projects); else toast(`Copia recuperada: ${plural(projects.length, "proyecto", "proyectos")}`);
    }, field("Archivo de la copia", file)));
  $("dialog").className = "narrow";
}

function showRecovered(projects) {
  const ids = projects.map((p) => p.id), again = projects.filter((p) => p.again).length;
  openDialog(h("h2", {}, projects.length === 1 ? "Proyecto recuperado" : `${projects.length} proyectos recuperados`),
    h("div", { class: "panel flush" }, state.projects.filter((p) => ids.includes(p.id)).map((p) => h("div", { class: "project" },
      h("div", { class: "grow" }, link(`#/${p.id}/tests`, { class: "cover" }, p.name),
        h("div", { class: "muted small" }, [p.client, plural(p.tasks, "prueba", "pruebas"), plural(p.findings, "hallazgo", "hallazgos")].join(" · "))), scopePill(p.scope)))),
    again > 0 && h("p", {}, again === 1 && projects.length === 1 ? "Ya tenías uno con ese nombre, así que este lleva la fecha de la copia." : "Los que ya tenías con el mismo nombre llevan la fecha de la copia."),
    h("p", { class: "muted" }, "El alcance viene de la copia: revísalo antes de lanzar pruebas."),
    h("div", { class: "row end" }, h("button", { type: "button", class: "primary", onclick: closeDialog }, "Cerrar")));
  $("dialog").className = "narrow";
}

const copiesMenu = () => menu("Copias de seguridad", () => [
  ["Guardar copia de todo…", () => saveCopy(state.projects, "todos los proyectos")], ["Recuperar una copia…", restoreCopy]]);

const guarded = (work) => () => busy(work).catch((error) => toast(error.message));
const projectMenu = (p) => menu(`Acciones de ${p.name}`, () => [
  ["Pruebas", () => visit(`#/${p.id}/tests`)], ["Resultados", () => visit(`#/${p.id}/results`)],
  ["Informe", () => visit(`#/${p.id}/report`)], ["Datos y alcance", () => visit(`#/${p.id}/setup`)],
  ["Guardar copia…", () => saveCopy([p], `«${p.name}»`)],
  [p.archived ? "Sacar del archivo" : "Archivar proyecto", guarded(() => setArchived([p], !p.archived))],
  ["Eliminar proyecto…", () => confirmDelete(p.name, [p]), true]]);
// A folder may be showing only some of its projects; its actions reach all of them.
const clientMenu = (client) => menu(`Acciones de ${client.name}`, () => {
  const all = state.projects.filter((p) => plain(p.client) === client.key), active = all.filter((p) => !p.archived);
  return [["Nuevo proyecto", () => newProject(client.name)], ["Cambiar nombre del cliente", () => renameClient(client)],
    ["Guardar copia de la carpeta…", () => saveCopy(all, `la carpeta «${client.name}»`)],
    active.length ? ["Archivar carpeta", guarded(() => setArchived(active, true))] : ["Sacar carpeta del archivo", guarded(() => setArchived(all, false))],
    ["Eliminar carpeta…", () => confirmDelete(client.name, all), true]];
});

function newProject(clientName = "") {
  if (!leave()) return;
  const client = h("input", { required: true, maxlength: 120, list: "clients", value: clientName, autocomplete: "off" });
  const name = h("input", { required: true, maxlength: 120, placeholder: "Ej.: Auditoría web 2026" });
  openDialog(h("h2", {}, "Nuevo proyecto"), h("form", { onsubmit: act(async () => {
    const { id } = await api("projects", { name: name.value, client: knownClient(client.value) });
    closeDialog();
    state = await api("state");
    location.hash = `#/${id}/setup`;
  }) }, field("Cliente (elige uno o escribe uno nuevo)", client), h("datalist", { id: "clients" }, clientNames().map((n) => h("option", { value: n }))),
  field("Nombre del proyecto (será el título del informe)", name),
  h("div", { class: "row end" }, h("button", { type: "button", onclick: dismissDialog }, "Cancelar"), h("button", { class: "primary" }, "Crear"))));
  $("dialog").className = "narrow";
  if (clientName) name.focus();
}

function renameClient(client) {
  const all = state.projects.filter((p) => plain(p.client) === client.key);
  const input = h("input", { required: true, maxlength: 120, value: client.name });
  openDialog(h("h2", {}, "Cambiar nombre del cliente"),
    h("p", { class: "muted" }, `Cambia en ${plural(all.length, "proyecto", "proyectos")} y en sus informes. Si ya existe otro cliente con ese nombre, se juntan.`),
    h("form", { onsubmit: act(async () => {
      const name = plain(input.value) === client.key ? input.value : knownClient(input.value);
      for (const p of all) await api(`projects/${p.id}/details`, { client: name });
      closeDialog();
      if (project) { project = await api("projects/" + project.id); render(); }
      await reloadState();
    }) }, field("Nombre", input),
    h("div", { class: "row end" }, h("button", { type: "button", onclick: dismissDialog }, "Cancelar"), h("button", { class: "primary" }, "Guardar"))));
  $("dialog").className = "narrow";
}

// ── Side tree ───────────────────────────────────────────────────────────────

let treeQuery = "";

// Legal notice of the AGPLv3: whoever runs a modified version for others must
// point SOURCE_URL to the code of that version and keep the attribution.
const ORIGIN_URL = "https://github.com/mateogal/netspion", SOURCE_URL = ORIGIN_URL;
const outside = (url, text) => h("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, text);
fill($("legal"), h("span", {}, "© 2024-2026 · ", outside(ORIGIN_URL, "Netspion"), ", creado por Mateo Galagorri"),
  h("span", {}, "Software libre con licencia ", outside(SOURCE_URL + "/blob/master/LICENSE.md", "GNU AGPLv3"), ", sin garantía · ",
    outside(SOURCE_URL + "/blob/master/NOTICE.md", "Condiciones"), " · ", outside(SOURCE_URL, "Código fuente")));

function renderSide() {
  const mac = navigator.platform.startsWith("Mac");
  fill($("side"), h("div", { class: "brand" }, link("#", {}, "Netspion"),
    iconButton("cross", "Cerrar menú", () => document.body.classList.remove("side-open"), { class: "icon-only only-narrow" })),
  h("button", { type: "button", class: "quick", onclick: openPalette }, icon("search"), h("span", { class: "grow" }, "Búsqueda rápida"), h("kbd", {}, mac ? "⌘ K" : "Ctrl K")),
  h("nav", { id: "side-pages", "aria-label": "Páginas" }),
  h("div", { class: "side-title" }, h("span", { class: "grow" }, "Clientes"), iconButton("plus", "Nuevo proyecto", () => newProject())),
  h("div", { id: "side-filter" }, searchBox("Filtrar clientes", treeQuery, (value) => { treeQuery = value; renderTree(); })),
  h("nav", { id: "tree", "aria-label": "Clientes y proyectos" }));
  renderTree();
}

function treeLink(p) {
  const scope = scopeState(p.scope), here = project && project.id === p.id;
  return h("div", { class: "tree-row" }, link(`#/${p.id}/${here ? tab : "tests"}`, { "aria-current": here ? "page" : null, "data-key": "tree-" + p.id, title: `${p.client} · ${p.name}` },
    p.running ? spinner(`${p.running} en marcha`) : h("span", { class: "dot " + (p.archived ? "" : scope.level), role: "img", "aria-label": scope.text, title: scope.text }),
    h("span", { class: "grow clip" }, p.name)), projectMenu(p));
}

function renderTree() {
  if (!$("tree")) return;
  const active = state.projects.filter((p) => !p.archived), archived = state.projects.filter((p) => p.archived);
  const running = state.projects.reduce((n, p) => n + p.running, 0);
  document.title = (running ? `(${running}) ` : "") + `${project ? project.details.name : PAGES[page][0]} · Netspion`;
  fill($("side-pages"), Object.entries(PAGES).map(([key, [title, name]]) => link(`#/${key}`, { "aria-current": !project && key === page ? "page" : null, "data-key": "page-" + key },
    icon(name), h("span", { class: "grow" }, title), key === "projects" && running > 0 && h("span", { class: "count run", title: "Pruebas en marcha" }, String(running)))));
  $("side-filter").hidden = state.projects.length < 6;
  const found = active.filter((p) => matches(treeQuery, p.client, p.name));
  const clients = byClient(found).sort(alphabetical), searching = Boolean(treeQuery.trim());
  const folder = (c) => fold((searching ? "find-" : "tree-") + c.key,
    searching || clients.length <= 3 || c.projects.some((p) => p.running || (project && p.id === project.id)),
    [icon("folder"), h("span", { class: "grow clip", title: c.name }, c.name),
      c.projects.some((p) => p.running) && spinner("Pruebas en marcha"), h("span", { class: "count" }, String(c.projects.length)), clientMenu(c)],
    c.projects.sort(SORTS.recent[1]).map(treeLink));
  fill($("tree"), clients.map(folder),
    !clients.length && h("p", { class: "muted small pad" }, searching ? "Sin coincidencias." : "Todavía no hay proyectos."),
    archived.length > 0 && !searching && h("div", { class: "side-end" }, fold("tree:archived", archived.some((p) => project && p.id === project.id),
      [icon("archive"), h("span", { class: "grow" }, "Archivados"), h("span", { class: "count" }, String(archived.length))], archived.map(treeLink))));
}

// ── List of projects ────────────────────────────────────────────────────────

const firstProject = () => h("div", { class: "panel" }, empty("folder", "Crea tu primer proyecto",
  "Cada proyecto reúne el alcance, las pruebas, los hallazgos y el informe. Los proyectos se guardan en la carpeta de su cliente.",
  h("button", { class: "primary", type: "button", onclick: () => newProject() }, icon("plus"), "Nuevo proyecto"),
  h("button", { type: "button", onclick: restoreCopy }, icon("restore"), "Recuperar una copia")));

function renderProjects() {
  if (!state.projects.length) return fill($("main"), topbar(), temporaryNotice(), firstProject());
  const list = h("div", { id: "home-list" }), filters = h("div", { id: "home-filters" });
  const select = (key, label, items) => h("select", { "aria-label": label, title: label, value: home[key], onchange: (event) => { home[key] = event.target.value; fillProjects(); } }, options(items));
  fill($("main"), topbar(), h("div", { class: "head" }, h("h1", { class: "grow" }, "Proyectos"), copiesMenu(),
    h("button", { class: "primary", type: "button", onclick: () => newProject() }, icon("plus"), "Nuevo proyecto")), temporaryNotice(),
  h("div", { class: "toolbar" }, searchBox("Buscar cliente o proyecto", home.query, (value) => { home.query = value; fillProjects(); }),
    select("group", "Agrupar", { client: "Agrupar por cliente", none: "Sin agrupar" }),
    select("sort", "Ordenar", Object.fromEntries(Object.entries(SORTS).map(([k, [label]]) => [k, label])))), filters, list);
  fillProjects();
}

const temporaryNotice = () => state.temporary && h("div", { class: "notice" }, icon("alert"), h("div", {}, h("strong", {}, "Los resultados están en una carpeta temporal. "),
  `${state.results_root} puede borrarse al reiniciar. Para trabajo con clientes, define NETSPION_RESULTS_DIR en una carpeta permanente y vuelve a abrir el panel.`));

function fillProjects() {
  if (!$("home-list") || !state.projects.length) return renderProjects();
  const found = state.projects.filter((p) => matches(home.query, p.client, p.name));
  fill($("home-filters"), chips("Mostrar", Object.fromEntries(Object.entries(FILTERS).map(([key, [label, test]]) => [key, [label, found.filter(test).length]])),
    home.filter, (key) => { home.filter = key; fillProjects(); }));
  const shown = found.filter(FILTERS[home.filter][1]).sort(SORTS[home.sort][1]);
  if (!shown.length) return fill($("home-list"), h("div", { class: "panel" }, empty("search", "No hay proyectos que mostrar", "Cambia la búsqueda o el filtro.")));
  if (home.group === "none") return fill($("home-list"), h("div", { class: "panel flush" }, shown.map((p) => projectRow(p, true))));
  const clients = byClient(shown), all = clients.length <= 5 || home.query.trim();
  fill($("home-list"), clients.map((c, i) => h("section", { class: "client" },
    fold(`home-${home.query.trim() ? "find" : home.filter}-${c.key}`, all || i < 2 || c.projects.some((p) => p.running),
      [icon("folder"), h("span", { class: "grow clip" }, h("strong", {}, c.name), h("span", { class: "muted small" }, "  " + plural(c.projects.length, "proyecto", "proyectos"))),
        runningPill(c.projects.reduce((n, p) => n + p.running, 0)), severitySummary(openTotal(c.projects))],
      c.projects.map((p) => projectRow(p, false)), { class: "panel flush" }),
    h("div", { class: "client-actions" }, iconButton("plus", `Nuevo proyecto de ${c.name}`, () => newProject(c.name)), clientMenu(c)))));
}

const projectRow = (p, client) => h("div", { class: "project" },
  h("div", { class: "grow" }, link(`#/${p.id}/tests`, { class: "cover", "data-key": "row-" + p.id }, p.name),
    h("div", { class: "muted small" }, [client && p.client, ago(p.last_activity), plural(p.tasks, "prueba", "pruebas"), plural(p.findings, "hallazgo", "hallazgos")].filter(Boolean).join(" · "))),
  runningPill(p.running), severitySummary(p.open), p.archived ? h("span", { class: "pill" }, icon("archive"), "Archivado") : scopePill(p.scope), projectMenu(p));

const topbar = () => h("div", { class: "topbar only-narrow" }, iconButton("menu", "Abrir menú", () => document.body.classList.add("side-open")),
  h("span", { class: "grow" }, "Netspion"), iconButton("search", "Búsqueda rápida", openPalette));

// ── Quick search (Ctrl+K) ───────────────────────────────────────────────────

function paletteItems() {
  const items = [];
  const add = (section, text, detail, run, name) => items.push({ section, text, detail, run, name });
  if (project) {
    for (const [key, label] of Object.entries(TABS)) add("Este proyecto", label, "Ir a la sección", () => visit(`#/${project.id}/${key}`), "file");
  }
  for (const p of [...state.projects].sort((a, b) => a.archived - b.archived || SORTS.recent[1](a, b))) {
    add("Proyectos", p.name, p.client + (p.archived ? " · archivado" : ""), () => visit(`#/${p.id}/tests`), "folder");
  }
  if (project) {
    for (const phase of catalog.phases) for (const step of phase.steps) {
      add("Configurar una prueba", step.title, phase.title.replace(/^\d+\. /, ""), () => configure(step), "tune");
    }
    for (const f of project.findings) add("Hallazgos", f.title, SEVERITY[f.severity], () => editFinding(f), "alert");
    for (const t of project.tasks.slice(0, 200)) add("Resultados", t.title, t.command, () => openOutput(t.id), "clock");
  }
  add("Acciones", "Nuevo proyecto", "", () => newProject(), "plus");
  if (project) add("Acciones", "Guardar copia de este proyecto", project.details.name, () => saveCopy([ownSummary()], `«${project.details.name}»`), "save");
  add("Acciones", "Recuperar una copia", "Proyectos guardados en un archivo", restoreCopy, "restore");
  for (const [key, [title, name]] of Object.entries(PAGES)) add("Ir a", title, "", () => visit(`#/${key}`), name);
  return items;
}

function openPalette() {
  if (document.querySelector("dialog[open]")) return;
  document.body.classList.remove("side-open");
  closeMenu();
  const box = $("palette"), items = paletteItems();
  let shown = [], at = 0;
  const list = h("div", { id: "palette-list", role: "listbox", "aria-label": "Resultados de la búsqueda" });
  const mark = () => {
    list.querySelectorAll("[role=option]").forEach((node, i) => {
      node.setAttribute("aria-selected", String(i === at));
      if (i === at) node.scrollIntoView({ block: "nearest" });
    });
    input.setAttribute("aria-activedescendant", shown.length ? "option-" + at : "");
  };
  const pick = (item) => { box.close(); busy(async () => item.run()).catch((error) => toast(error.message)); };
  const update = () => {
    const query = input.value.trim(), counts = {};
    shown = items.filter((item) => matches(query, item.text, item.detail) && (counts[item.section] = (counts[item.section] || 0) + 1) <= (query ? 8 : 5));
    at = 0;
    let section = "";
    fill(list, shown.length ? shown.map((item, i) => [item.section !== section && h("div", { class: "palette-title", role: "presentation" }, section = item.section),
      h("div", { role: "option", id: "option-" + i, onclick: () => pick(item), onmousemove: () => { if (at !== i) { at = i; mark(); } } },
        icon(item.name), h("span", { class: "clip" }, item.text), h("span", { class: "muted small grow clip" }, item.detail))]) : h("p", { class: "muted pad" }, "Sin coincidencias."));
    mark();
  };
  const input = h("input", { type: "text", role: "combobox", "aria-expanded": "true", "aria-controls": "palette-list", "aria-label": "Búsqueda rápida",
    placeholder: project ? "Proyecto, herramienta, resultado, hallazgo…" : "Cliente o proyecto…", autocomplete: "off", spellcheck: "false", oninput: update,
    onkeydown: (event) => {
      if (event.key === "ArrowDown" || event.key === "ArrowUp") at = shown.length && (at + (event.key === "ArrowDown" ? 1 : -1) + shown.length) % shown.length;
      else if (event.key === "Enter") { if (shown[at]) pick(shown[at]); } else return;
      event.preventDefault();
      mark();
    } });
  box.replaceChildren(h("div", { class: "palette-input" }, icon("search"), input, h("kbd", {}, "Esc")), list);
  update();
  box.showModal();
  input.focus();
}

document.addEventListener("click", (event) => {
  if (!event.target.closest("#side, .topbar, .menu, dialog")) document.body.classList.remove("side-open");
});
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") document.body.classList.remove("side-open");
  if ((event.ctrlKey || event.metaKey) && !event.shiftKey && !event.altKey && event.key.toLowerCase() === "k") { event.preventDefault(); if (state && catalog) openPalette(); }
});
