// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"use strict";
// One project: its tests, results, findings, report and settings.

const SEVERITY = { critical: "Crítica", high: "Alta", medium: "Media", low: "Baja", info: "Informativa" };
const STATE = { open: "Abierto", fixed: "Corregido", accepted: "Riesgo aceptado" };
const STATUS = { running: "En ejecución", completed: "Completada", failed: "Con error", terminated: "Detenida", unknown: "Sin datos" };
const STATUS_ICON = { completed: "check", failed: "alert", terminated: "stop", unknown: "clock" };
const TABS = { tests: "Pruebas", cves: "CVE", results: "Resultados", findings: "Hallazgos", report: "Informe", setup: "Datos y alcance" };
const CVSS = {
  AV: ["Vector de ataque", { N: "Red", A: "Red adyacente", L: "Local", P: "Físico" }],
  AC: ["Complejidad", { L: "Baja", H: "Alta" }],
  PR: ["Privilegios necesarios", { N: "Ninguno", L: "Bajos", H: "Altos" }],
  UI: ["Interacción del usuario", { N: "Ninguna", R: "Requerida" }],
  S: ["Alcance del impacto", { U: "Sin cambio", C: "Cambia" }],
  C: ["Confidencialidad", { N: "Ninguna", L: "Baja", H: "Alta" }],
  I: ["Integridad", { N: "Ninguna", L: "Baja", H: "Alta" }],
  A: ["Disponibilidad", { N: "Ninguna", L: "Baja", H: "Alta" }],
};

let state = null, catalog = null, project = null, tab = "tests", timer = 0, writes = 0;
const targets = {}; // per project: target, profile and phase chosen in Tests
const results = { query: "", status: "all", group: "phase", open: new Set() };
const found = { query: "", status: "open" };

async function post(operation, body) {
  const id = project.id, fresh = await api(`projects/${id}/${operation}`, body);
  writes++;
  if (project && project.id === id) project = fresh; // another one may have been opened meanwhile
}
const badge = (severity) => h("span", { class: "badge sev-" + severity }, SEVERITY[severity]);
const statusMark = (status) => h("span", { class: "status " + status, title: STATUS[status] },
  status === "running" ? spinner(STATUS[status]) : icon(STATUS_ICON[status], STATUS[status]));
const taskById = (id) => project.tasks.find((t) => t.id === id);

// A form of the page: what is typed in it stays until it is saved or discarded, even if the page is drawn again.
function form(name, done, save, ...children) {
  const node = h("form", { id: `${name}-${project.id}`, "data-kept": true, onsubmit: act(async () => {
    const sent = controls(node).map((c) => c.value);
    await save();
    controls(node).forEach((c, i) => { c.defaultValue = sent[i]; }); // what was typed meanwhile is not saved yet
    if (node.isConnected) render();
    toast(done);
  }) }, children);
  for (const c of controls(node)) c.defaultValue = c.value;
  return node;
}
// Only what was changed here, so as not to undo what was saved from another window.
const saveDetails = (parts) => post("details", Object.fromEntries(Object.entries(parts).filter(([, c]) => isEdited(c)).map(([key, c]) => [key, c.value])));

// ── Navigation ──────────────────────────────────────────────────────────────

async function route() {
  const [, id, wanted] = location.hash.split("/"), then = route.then;
  route.shown = location.hash;
  route.then = null;
  hideTip();
  closeMenu();
  document.body.classList.remove("side-open");
  if ($("dialog").open) closeDialog();
  if (!id || PAGES[id]) {
    project = null;
    page = id || "home";
    state = await busy(() => api("state"));
    if (route.shown !== location.hash || project) return; // somewhere else was opened meanwhile
    renderTree();
    PAGES[page][2]();
    scrollTo(0, 0);
    return schedule();
  }
  if (!project || project.id !== id) {
    project = null;
    fill($("main"), topbar(), skeleton());
    let loaded;
    try { loaded = await busy(() => api("projects/" + id)); } catch (error) { toast(error.message); location.hash = ""; return; }
    if (location.hash.split("/")[1] !== id) return; // another project was opened meanwhile
    project = loaded;
    results.query = found.query = "";
    results.status = "all";
    found.status = "open";
    results.open.clear();
    cve.picked.clear();
  }
  tab = TABS[wanted] ? wanted : "tests";
  renderTree();
  render();
  scrollTo(0, 0);
  schedule();
  then?.();
}

// The open project in the shape of the list, for the actions both share.
const ownSummary = () => ({ id: project.id, name: project.details.name, client: project.details.client, archived: project.archived,
  running: running().length, tasks: project.tasks.length, findings: project.findings.length });

function render() {
  const typed = keptForms().map((node) => [node.id, controls(node).map((c) => isEdited(c) ? c.value : null)]);
  const d = project.details, siblings = state.projects.filter((p) => plain(p.client) === plain(d.client) && (!p.archived || p.id === project.id));
  const client = siblings.length > 1 ? menu(`Proyectos de ${d.client}`, () => siblings.map((p) => [p.name, () => visit(`#/${p.id}/tests`)]),
    h("button", { type: "button", class: "crumb" }, d.client, icon("chevron"))) : h("span", {}, d.client);
  const body = { tests: renderTests, cves: renderCves, results: renderResults, findings: renderFindings, report: renderReport, setup: renderSetup }[tab]();
  fill($("main"), topbar(), h("div", { class: "crumbs" }, link("#/projects", {}, "Proyectos"), h("span", { "aria-hidden": "true" }, "/"), client),
    h("div", { class: "head" }, h("h1", {}, d.name), h("div", { id: "head-pills", class: "row grow" }), projectMenu(ownSummary())),
    h("nav", { id: "tabs", class: "tabs", "aria-label": "Secciones del proyecto" }), ...body);
  fillHead();
  for (const [id, values] of typed) if ($(id)) controls($(id)).forEach((c, i) => { c.value = values[i] ?? c.value; });
}

function fillHead() {
  fill($("head-pills"), project.archived && h("span", { class: "pill" }, icon("archive"), "Archivado"), scopePill(project.scope), runningPill(running().length));
  const note = { results: project.tasks.length, findings: project.findings.length, report: project.pending.length && plural(project.pending.length, "pendiente", "pendientes") };
  fill($("tabs"), Object.entries(TABS).map(([key, label]) => h("button", { type: "button", "data-key": "tab-" + key, "aria-current": key === tab ? "page" : null,
    onclick: () => go(key) }, label, note[key] ? h("span", { class: "count" }, String(note[key])) : null,
  key === "setup" && project.scope.problem && icon("alert", "El alcance necesita atención"))));
}

const go = (key) => visit(`#/${project.id}/${key}`);

// ── Refreshing ──────────────────────────────────────────────────────────────

const running = () => project.tasks.filter((t) => t.status === "running");
const isBusy = () => Boolean(project && (project.queue.waiting.length || running().length)) || state.projects.some((p) => p.running);

function schedule() {
  clearTimeout(timer);
  timer = setTimeout(pulse, document.hidden ? 15000 : isBusy() ? 2000 : 12000);
}

// Keeps the tree, the counters and the running tasks current without touching forms.
async function pulse() {
  clearTimeout(timer);
  const id = project && project.id, before = writes;
  try {
    const [summary, fresh] = await Promise.all([api("state"), id && api("projects/" + id)]);
    $("offline").hidden = true;
    const changed = JSON.stringify(summary) !== JSON.stringify(state);
    state = summary;
    if (changed) renderTree();
    if (fresh && project && project.id === id && writes === before) {
      const old = new Map(project.tasks.map((t) => [t.id, t.status]));
      for (const t of fresh.tasks) if (old.get(t.id) === "running" && t.status !== "running") toast(`${t.title}: ${STATUS[t.status].toLowerCase()}`);
      const scoped = JSON.stringify(fresh.scope) !== JSON.stringify(project.scope);
      project = fresh;
      if (scoped && (tab === "tests" || tab === "cves")) render(); else fillHead();
      if (tab === "tests" && $("activity")) { fillActivity(); fillPhases(); }
      if (tab === "results" && $("results")) fillResults();
    } else if (!project && !id && changed) await PAGES[page][3]();
  } catch (error) {
    if (id && (!project || project.id !== id)) return schedule(); // it was closed or deleted meanwhile
    $("offline").textContent = error.status === 401 ? "El panel se reinició: abre la dirección nueva que aparece en la terminal." : error.message;
    $("offline").hidden = false;
  }
  schedule();
}

// ── Tests: target, phases and launches ──────────────────────────────────────

const TARGET = { domain: "Dominio", url: "URL", network: "IP o red" };
const bare = (network) => network.replace(/\/(32|128)$/, "");

// Target and profile of each project while the page is open. What was not typed by hand follows the scope.
function targetOf() {
  const s = project.scope, domain = s.domains.find((d) => !d.startsWith("*.")) || "", network = bare(s.targets[0] || "");
  const host = domain || (network.includes("/") ? "" : network.includes(":") ? `[${network}]` : network);
  const suggested = { domain, network, url: host && `https://${host}/` };
  const target = targets[project.id] ??= { ...suggested, suggested, profile: "balanced", phase: "recon" };
  for (const key of Object.keys(TARGET)) if (target[key] === target.suggested[key]) target[key] = suggested[key];
  target.suggested = suggested;
  return target;
}
const profileOf = () => catalog.profiles.find((p) => p.name === targetOf().profile);

function paramsOf(step) {
  const target = targetOf(), profile = profileOf().values;
  return Object.fromEntries([...step.needs, ...step.accepts].map((p) => [p.name,
    p.secret ? "" : p.name in TARGET ? target[p.name].trim() : step.values[p.name] ?? profile[p.name] ?? p.default]));
}

// Why a step cannot run yet; empty when one click is enough.
function blocked(step) {
  if (step.missing.length === step.tools) return `Falta instalar: ${step.missing.join(", ")}`;
  const params = paramsOf(step), names = [...step.needs.map((p) => p.name), ...step.requires];
  const empty = names.filter((name) => !params[name]);
  const labels = Object.fromEntries([...step.needs, ...step.accepts].map((p) => [p.name, p.label]));
  return empty.length ? `Falta: ${empty.map((name) => labels[name].toLowerCase()).join(", ")}` : "";
}
const ready = (phase) => phase.steps.filter((s) => s.auto && !blocked(s));
const request = (step, params) => ({ module: step.module, action: step.action, params: params || paramsOf(step) });


async function launch(step, params, commands) {
  const result = await api(`projects/${project.id}/run`, { ...request(step, params), commands });
  toast(result.errors.length ? result.errors.join("; ") : `${step.title}: en marcha`);
  await pulse();
}

async function enqueue(steps) {
  await post("queue", { items: steps.map((s) => request(s)) });
  toast(steps.length === 1 ? "1 prueba en marcha" : `${steps.length} pruebas en marcha, tres a la vez como máximo`);
  fillActivity();
  await pulse();
}

function renderTests() {
  const launcher = h("div", { class: "grow" }), activity = h("aside", { id: "activity", class: "activity", "aria-label": "Actividad" });
  renderLauncher(launcher);
  fillActivity(activity);
  return [project.scope.problem && h("div", { class: "notice" }, icon("alert"), h("div", { class: "grow" }, h("strong", {}, "Las pruebas están bloqueadas. "), project.scope.problem),
    h("button", { type: "button", onclick: () => go("setup") }, "Definir alcance")),
  h("div", { class: "split" }, launcher, activity)];
}

function renderLauncher(box) {
  const target = targetOf(), scope = project.scope, off = Boolean(scope.problem);
  const phases = h("section", { id: "phases", class: "panel" }), summary = h("p", { class: "muted small" }), brief = h("span", { class: "grow clip muted" });
  const all = h("button", { type: "button", onclick: act(async () => {
    const steps = catalog.phases.slice(0, 4).flatMap(ready);
    if (!steps.length) throw new Error("No hay pruebas listas: completa el objetivo o instala las herramientas.");
    const aim = Object.keys(TARGET).map((k) => target[k]).filter(Boolean).join(", ");
    if (confirm(`Se lanzarán ${steps.length} pruebas de las fases 1 a 4 con el perfil ${profileOf().title} contra: ${aim}`)) await enqueue(steps);
  }) }, icon("play"), "Ejecutar fases 1 a 4");
  const update = () => {
    summary.textContent = profileOf().summary;
    brief.textContent = [...Object.keys(TARGET).map((k) => target[k]).filter(Boolean), profileOf().title].join(" · ");
    all.disabled = off;
    fillPhases(phases);
  };
  const hints = { domain: scope.domains.filter((d) => !d.startsWith("*.")), network: scope.targets.map(bare), url: [] };
  const profile = h("select", { value: target.profile, onchange: () => { target.profile = profile.value; update(); } },
    catalog.profiles.map((p) => h("option", { value: p.name }, p.title)));
  update();
  fill(box, h("div", { class: "panel target" },
    fold("target-" + project.id, !project.tasks.length, [h("strong", {}, "Objetivo e intensidad"), brief], [
      h("div", { class: "grid" }, Object.entries(TARGET).map(([key, label]) => {
        const input = h("input", { value: target[key], list: hints[key].length ? "hint-" + key : null, autocomplete: "off", spellcheck: "false",
          oninput: () => { target[key] = input.value; update(); } });
        return [field(label, input), hints[key].length > 0 && h("datalist", { id: "hint-" + key }, hints[key].map((v) => h("option", { value: v })))];
      }), field("Perfil", profile)), summary]), all), phases);
}

const runsOf = (step) => project.tasks.filter((t) => t.action === `${step.module}.${step.action}`);

function fillPhases(box = $("phases")) {
  if (!box) return;
  const off = Boolean(project.scope.problem), target = targetOf(), phase = catalog.phases.find((p) => p.name === target.phase);
  const steps = ready(phase), automatic = phase.steps.some((s) => s.auto);
  const progress = (p) => {
    const done = p.steps.filter((s) => runsOf(s).some((t) => t.status === "completed")).length;
    return done > 0 && h("small", {}, `${done} de ${p.steps.length} completadas`);
  };
  const names = [...new Set(phase.steps.map((s) => s.group))];
  fill(box, h("div", { class: "phases", role: "group", "aria-label": "Fases" }, catalog.phases.map((p) => {
    const [, number, title] = p.title.match(/^(\d+)\. (.*)$/);
    return h("button", { type: "button", "data-key": "phase-" + p.name, "aria-current": p === phase ? "step" : null, onclick: () => { target.phase = p.name; fillPhases(box); } },
      h("span", { class: "number" }, number), h("span", { class: "grow" }, title, progress(p)),
      p.steps.some((s) => runsOf(s).some((t) => t.status === "running")) && spinner("En marcha"));
  })),
  h("div", { class: "row phase-head" }, h("p", { class: "grow" }, phase.goal),
    automatic && h("button", { type: "button", class: "primary", "data-key": "run-phase", disabled: off || !steps.length, onclick: act(() => enqueue(steps)) },
      icon("play"), `Ejecutar fase (${plural(steps.length, "prueba", "pruebas")})`)),
  names.map((name) => {
    const all = phase.steps.filter((s) => s.group === name), problems = new Set(all.map(blocked));
    const common = problems.size === 1 ? [...problems][0] : ""; // said once in the heading instead of in every row
    return fold(`steps-${phase.name}-${name}`, true, [h("strong", { class: "grow" }, name), common && h("span", { class: "bad small" }, common),
      h("span", { class: "count" }, String(all.length))], all.map((step) => stepRow(step, off, !common, automatic)));
  }),
  phase.cli && h("div", { class: "cli" }, h("p", { class: "muted" }, phase.cli),
    h("code", {}, "python3 main.py"), h("code", {}, `project use ${project.id}`)),
  phase.name === "report" && h("div", { class: "row" }, h("button", { type: "button", onclick: () => go("findings") }, "Registrar hallazgos"),
    h("button", { type: "button", class: "primary", onclick: () => go("report") }, "Preparar informe")));
}

function stepRow(step, off, explain, automatic) {
  const problem = blocked(step), last = runsOf(step)[0], key = `${step.module}.${step.action}`;
  return h("div", { class: "step" }, last ? statusMark(last.status) : h("span", { class: "status none", title: "Sin ejecutar" }),
    h("div", { class: "grow" }, h("h3", {}, step.title, automatic && !step.auto && h("span", { class: "tag", title: "No se incluye al ejecutar la fase completa" }, "Manual")),
      explain && problem && h("span", { class: "bad small" }, problem + " "), step.note && h("span", { class: "muted small" }, step.note)),
    last && h("button", { type: "button", class: "link small", "data-key": "last-" + key, onclick: act(() => openOutput(last.id)) },
      last.status === "running" ? clock(last.started_at) : ago(last.started_at)),
    iconButton("tune", `Configurar ${step.title}`, act(() => configure(step)), { "data-key": "set-" + key }),
    h("button", { type: "button", "data-key": "run-" + key, disabled: off || Boolean(problem), onclick: act(() => launch(step)) }, "Ejecutar"));
}

// Every parameter of one test, and the exact command, which can be edited by hand.
async function configure(step, given) {
  const inputs = {}, initial = { ...paramsOf(step), ...given }, id = project.id;
  const commands = h("div"), problem = h("p", { class: "bad small", role: "status" });
  let edited = false, latest = 0, delay = 0;
  const reset = h("button", { type: "button", class: "link", hidden: true, onclick: () => { edited = false; refresh(); } }, "Descartar mis cambios y volver a generarlo");
  const params = () => Object.fromEntries(Object.entries(inputs).map(([k, v]) => [k, v.value]));
  async function refresh() {
    const turn = ++latest;
    let plan = { commands: [] }, message = "";
    try { plan = await api(`projects/${id}/plan`, request(step, params())); } catch (error) { message = error.message; }
    if (turn !== latest || edited) return;
    fill(commands, plan.commands.map((c, i) => h("textarea", { class: "command", value: c.text, spellcheck: "false", "aria-label": `Comando ${i + 1}`,
      oninput: () => { edited = true; reset.hidden = false; problem.textContent = ""; } })));
    problem.textContent = message || plan.commands.map((c) => c.problem).filter(Boolean).join("; ");
    reset.hidden = true;
    run.disabled = Boolean(message);
  }
  const control = (p, needed) => {
    const input = p.choices.length ? h("select", { value: initial[p.name] }, p.choices.map((c) => h("option", { value: c },
      { "": "Predeterminado", Yes: "Sí", No: "No" }[c] ?? c)))
      : h("input", { value: initial[p.name], type: p.secret ? "password" : "text", autocomplete: "off", spellcheck: "false",
        inputmode: p.kind === "int" ? "numeric" : null });
    input.addEventListener("input", () => { clearTimeout(delay); if (!edited) delay = setTimeout(refresh, 250); });
    inputs[p.name] = input;
    return field(p.label + (needed ? "" : " (opcional)"), input);
  };
  const run = h("button", { class: "primary" }, "Ejecutar");
  const fields = [...step.needs.map((p) => control(p, true)), ...step.accepts.map((p) => control(p, step.requires.includes(p.name)))];
  await refresh();
  openDialog(h("h2", {}, step.title), step.note && h("p", { class: "muted" }, step.note),
    h("form", { onsubmit: act(async () => {
      clearTimeout(delay);
      await launch(step, params(), edited ? [...commands.children].map((c) => c.value) : undefined);
      closeDialog();
    }) }, h("div", { class: "grid" }, fields), h("h3", {}, "Comando"),
    h("p", { class: "muted small" }, "Puedes cambiarlo a mano. Se comprueba el alcance al ejecutarlo; los campos secretos aparecen como {{campo}}."),
    commands, problem, reset,
    h("div", { class: "row end" }, h("button", { type: "button", onclick: dismissDialog }, "Cancelar"), run)));
}

// ── Activity: what is running, waiting and just finished ────────────────────

function liveCard(t) {
  const { percent, line } = t.progress || { percent: null, line: "" };
  return h("div", { class: "live" }, h("div", { class: "row" }, spinner(), h("strong", { class: "grow clip", title: t.title }, t.title), clock(t.started_at)),
    bar(percent, `Avance de ${t.title}`),
    h("div", { class: "row small" }, h("span", { class: "grow clip muted mono", title: line }, line || "Esperando la primera respuesta…"),
      percent !== null && h("span", { title: "Avance de la etapa actual, según la herramienta" }, `${Math.floor(percent)} %`)),
    h("div", { class: "row end" }, h("button", { type: "button", class: "link", "data-key": "see-" + t.id, onclick: act(() => openOutput(t.id)) }, "Ver salida"),
      h("button", { type: "button", class: "link bad", "data-key": "stop-" + t.id, onclick: act(() => stopTask(t.id)) }, "Detener")));
}

async function stopTask(id) {
  await api(`projects/${project.id}/stop`, { task_id: id });
  await pulse();
}

function fillActivity(box = $("activity")) {
  if (!box) return;
  const { waiting, errors, total, done } = project.queue, live = running(), recent = project.tasks.filter((t) => t.status !== "running").slice(0, 6);
  box.classList.toggle("idle", !live.length && !waiting.length && !errors.length);
  const pending = waiting.length > 0 || (live.length > 0 && total > done);
  fill(box, h("section", { class: "panel" }, h("div", { class: "row" }, h("h2", { class: "grow" }, "Actividad"), live.length > 0 && h("span", { class: "count run" }, String(live.length))),
    pending && total > 1 && h("div", { class: "overall" }, h("div", { class: "row small" }, h("span", { class: "grow" }, "Tanda en marcha"), h("strong", {}, `${done} de ${total}`)),
      bar(100 * done / total, "Avance de la tanda")),
    live.map(liveCard),
    waiting.length > 0 && fold("queue", false, [h("span", { class: "grow" }, "En espera"), h("span", { class: "count" }, String(waiting.length))], [
      h("ol", { class: "small" }, waiting.map((name) => h("li", {}, name))),
      h("button", { type: "button", "data-key": "queue-clear", onclick: act(async () => { await post("queue-clear", {}); fillActivity(); }) }, "Cancelar las que esperan")]),
    errors.length > 0 && fold("queue-errors", true, [icon("alert"), h("span", { class: "grow bad" }, "No se pudieron lanzar"), h("span", { class: "count" }, String(errors.length))],
      h("ul", { class: "small" }, errors.map((e) => h("li", {}, e)))),
    !live.length && !waiting.length && h("p", { class: "muted small" }, project.tasks.length ? "No hay nada en marcha." : "Aquí verás el avance de cada prueba que lances."),
    recent.length > 0 && [h("h3", { class: "sub" }, "Últimos resultados"), recent.map((t) => h("button", { type: "button", class: "recent", "data-key": "recent-" + t.id, onclick: act(() => openOutput(t.id)) },
      statusMark(t.status), h("span", { class: "grow clip" }, t.title), h("span", { class: "muted small" }, ago(t.ended_at || t.started_at)))),
    h("button", { type: "button", class: "link", "data-key": "all-results", onclick: () => go("results") }, `Ver todos (${project.tasks.length})`)]));
}

// ── Results ─────────────────────────────────────────────────────────────────

const RESULT_FILTERS = { all: ["Todos", () => true], running: ["En marcha", (t) => t.status === "running"], completed: ["Completados", (t) => t.status === "completed"],
  failed: ["Con error o detenidos", (t) => ["failed", "terminated", "unknown"].includes(t.status)], report: ["En el informe", (t) => project.evidence.some((e) => e.task_id === t.id)] };
const PAGE = 20;

function renderResults() {
  if (!project.tasks.length) {
    return [h("section", { class: "panel" }, empty("clock", "Todavía no hay resultados", "Aparecerán aquí al ejecutar una prueba. También puedes traer tareas que lanzaste antes desde la CLI.",
      h("button", { type: "button", class: "primary", onclick: () => go("tests") }, "Ir a Pruebas"), h("button", { type: "button", onclick: act(importTasks) }, "Importar anteriores")))];
  }
  const list = h("div", { id: "results" }), filters = h("div", { id: "result-filters" });
  const group = h("select", { "aria-label": "Agrupar", value: results.group, onchange: () => { results.group = group.value; fillResults(); } },
    options({ phase: "Agrupar por fase", tool: "Agrupar por herramienta", day: "Agrupar por día", none: "Sin agrupar" }));
  fillResults(list, filters);
  return [h("div", { class: "toolbar" }, searchBox("Buscar por prueba, herramienta o comando", results.query, (value) => { results.query = value; fillResults(); }), group,
    h("button", { type: "button", onclick: act(importTasks) }, "Importar anteriores")), filters, list];
}

function fillResults(list = $("results"), filters = $("result-filters")) {
  if (!list) return;
  const hits = project.tasks.filter((t) => matches(results.query, t.title, t.tool, t.command));
  fill(filters, chips("Estado", Object.fromEntries(Object.entries(RESULT_FILTERS).map(([key, [label, test]]) => [key, [label, hits.filter(test).length]])),
    results.status, (key) => { results.status = key; fillResults(); }));
  const shown = hits.filter(RESULT_FILTERS[results.status][1]);
  if (!shown.length) return fill(list, h("section", { class: "panel" }, empty("search", "Ningún resultado coincide", "Cambia la búsqueda o el filtro.")));
  const phases = Object.fromEntries(catalog.phases.map((p) => [p.name, p.title]));
  const keyOf = { phase: (t) => phases[t.phase] || "Otras tareas", tool: (t) => t.tool, day: (t) => dayOf(t.started_at), none: () => "" }[results.group];
  const groups = new Map();
  for (const t of shown) groups.set(keyOf(t), [...(groups.get(keyOf(t)) || []), t]);
  const entries = [...groups];
  if (results.group === "phase" || results.group === "tool") entries.sort(([a], [b]) => a.localeCompare(b, "es", { numeric: true }));
  fill(list, entries.map(([name, tasks], i) => {
    const key = `${results.group}-${name}`, limit = results.open.has(key) ? Infinity : PAGE, failed = tasks.filter((t) => t.status === "failed").length;
    const rows = [tasks.slice(0, limit).map(resultRow), tasks.length > limit && h("button", { type: "button", class: "link pad", "data-key": "more-" + key,
      onclick: () => { results.open.add(key); fillResults(); } }, `Mostrar ${tasks.length - limit} más`)];
    if (!name) return h("section", { class: "panel flush" }, rows);
    return fold("results-" + key, results.group !== "day" || i < 3, [h("strong", { class: "grow clip" }, name),
      runningPill(tasks.filter((t) => t.status === "running").length), failed > 0 && h("span", { class: "bad small" }, `${failed} con error`), h("span", { class: "count" }, String(tasks.length))], rows, { class: "panel flush" });
  }));
}

function resultRow(t) {
  const used = project.evidence.some((e) => e.task_id === t.id);
  return h("div", { class: "result" }, statusMark(t.status),
    h("button", { type: "button", class: "grow open", "data-key": "open-" + t.id, onclick: act(() => openOutput(t.id)) },
      h("span", { class: "title" }, t.title, used && h("span", { class: "tag good" }, "En el informe"), t.attached && h("span", { class: "tag" }, "Importada")),
      h("code", { class: "clip", title: t.command }, t.command)),
    h("span", { class: "muted small times", title: when(t.started_at) }, ago(t.started_at), h("br"), t.status === "running" ? clock(t.started_at) : t.ended_at ? lasted(t.started_at, t.ended_at) : STATUS[t.status]),
    menu(`Acciones de ${t.title}`, () => [[used ? "Ver o editar evidencia" : "Ver o añadir al informe", guarded(() => openOutput(t.id))],
      ["Copiar comando", guarded(async () => { await navigator.clipboard.writeText(t.command); toast("Comando copiado"); })],
      t.status === "running" && ["Detener", guarded(() => stopTask(t.id)), true]]));
}

async function importTasks() {
  const available = await api(`projects/${project.id}/unassigned`);
  if (!available.length) return toast("No hay ejecuciones fuera de un proyecto.");
  const boxes = available.map((t) => h("input", { type: "checkbox", value: t.id }));
  openDialog(h("h2", {}, "Importar ejecuciones anteriores"),
    h("p", { class: "muted" }, "Son tareas lanzadas sin proyecto. Comprueba que pertenezcan a este cliente."),
    h("form", { onsubmit: act(async () => {
      await post("attach", { task_ids: boxes.filter((b) => b.checked).map((b) => b.value) });
      closeDialog(); render(); toast("Ejecuciones importadas");
    }) }, h("div", { class: "checks" }, available.map((t, i) => h("label", {}, boxes[i],
      h("span", {}, `${when(t.started_at)} · `, h("code", {}, t.command))))),
    h("div", { class: "row end" }, h("button", { type: "button", onclick: dismissDialog }, "Cancelar"), h("button", { class: "primary" }, "Importar"))));
}

// ── Output viewer and evidence editor ───────────────────────────────────────

async function openOutput(id) {
  const saved = project.evidence.find((e) => e.task_id === id);
  const stream = h("select", { value: saved ? saved.stream : "stdout", "data-ask": "no" }, options({ stdout: "Salida", stderr: "Errores y avisos" }));
  const first = h("input", { type: "number", min: 1, required: true, value: saved ? saved.first : 1 });
  const last = h("input", { type: "number", min: 1, required: true, value: saved ? saved.last : 60 });
  const title = h("input", { maxlength: 200, value: saved ? saved.title : "", placeholder: "Ej.: Enumeración de servicios" });
  const note = h("textarea", { value: saved ? saved.note : "", placeholder: "Qué se probó y qué demuestra este resultado" });
  const mask = h("textarea", { value: saved ? saved.mask.join("\n") : "", placeholder: "Un texto por línea" });
  const output = h("div", { class: "output", tabindex: 0, role: "region", "aria-label": "Salida de la herramienta" });
  const more = h("button", { type: "button", onclick: act(() => load(false)) }, "Cargar más líneas");
  const info = h("div", { class: "row small" });
  let count = 0, touched = Boolean(saved), complete = false, choice = null;

  const mark = () => { for (const line of output.children) line.classList.toggle("on", +line.dataset.n >= +first.value && +line.dataset.n <= +last.value); };
  async function load(reset) {
    if (reset) { output.replaceChildren(); count = 0; }
    let data;
    try { data = await api(`projects/${project.id}/output/${id}?stream=${stream.value}&first=${count + 1}`); }
    catch (error) { if (error.status !== 404) throw error; data = { lines: [], more: false }; }
    for (const text of data.lines) output.append(h("div", { class: "line", "data-n": ++count }, text || " "));
    if (!count) output.append(h("p", { class: "muted small" }, "  Sin salida."));
    more.hidden = !data.more;
    complete = !data.more;
    if (!touched) last.value = Math.max(1, Math.min(count, 60));
    mark();
  }
  output.addEventListener("click", (event) => {
    const line = event.target.closest(".line");
    if (!line || String(getSelection())) return;
    touched = choice.open = true;
    const n = +line.dataset.n;
    if (event.shiftKey) { if (n < +first.value) first.value = n; else last.value = n; }
    else { first.value = n; if (+last.value < n) last.value = n; }
    mark();
  });
  for (const input of [first, last]) input.addEventListener("input", () => { touched = true; mark(); });
  // While the tool runs, new output is added at the end; the last line may have grown.
  async function follow() {
    await new Promise((resolve) => setTimeout(resolve, 2000));
    if (!output.isConnected || !$("dialog").open) return;
    const now = project && taskById(id);
    describe(now);
    if (complete) {
      const end = output.scrollHeight - output.scrollTop - output.clientHeight < 40;
      if (count) { output.lastElementChild.remove(); count--; } else output.replaceChildren();
      await load(false);
      if (end) output.scrollTop = output.scrollHeight;
    }
    if (now && now.status === "running") return follow();
  }
  function describe(t) {
    if (!t) return;
    const percent = t.progress && t.progress.percent;
    fill(info, statusMark(t.status), h("span", {}, STATUS[t.status]), h("span", { class: "muted" }, when(t.started_at)),
      t.status === "running" ? [clock(t.started_at), h("div", { class: "grow" }, bar(percent, "Avance"))] : t.ended_at && h("span", { class: "muted" }, "Duró " + lasted(t.started_at, t.ended_at)));
  }
  stream.addEventListener("change", () => load(true).catch((error) => toast(error.message)));
  await load(true);

  const save = act(async () => {
    await post("evidence", { task_id: id, stream: stream.value, first: +first.value, last: +last.value, title: title.value, note: note.value, mask: lines(mask.value) });
    closeDialog(); render(); toast("Guardado en el informe");
  });
  const task = taskById(id);
  describe(task);
  openDialog(h("h2", {}, task ? task.title : id), task && h("code", { class: "wrap" }, task.command), info,
    h("form", { onsubmit: save }, output, more, choice = fold("evidence-" + id, Boolean(saved), h("strong", {}, "Elegir qué irá al informe"), [
      h("p", { class: "muted small" }, "Clic en una línea para marcar el inicio; Mayús+clic para el final."),
      h("div", { class: "grid" }, field("Origen", stream), field("Desde la línea", first), field("Hasta la línea", last)),
      field("Título en el informe", title), field("Comentario", note),
      field("Textos que se ocultarán en el informe (contraseñas, tokens, datos personales)", mask)]),
      h("div", { class: "row end" },
        saved && h("button", { type: "button", onclick: act(async () => { await post("evidence-delete", { task_id: id }); closeDialog(); render(); }) }, "Quitar del informe"),
        h("button", { type: "button", onclick: dismissDialog }, "Cerrar"),
        h("button", { class: "primary" }, saved ? "Guardar" : "Añadir al informe"))));
  const picking = () => output.classList.toggle("picking", choice.open);
  choice.addEventListener("toggle", picking);
  picking();
  if (task && task.status === "running") {
    output.scrollTop = output.scrollHeight;
    follow().catch((error) => toast(error.message));
  }
}

// ── Findings ────────────────────────────────────────────────────────────────

const FINDING_FILTERS = { open: ["Abiertos", (f) => f.status === "open"], fixed: ["Corregidos", (f) => f.status === "fixed"],
  accepted: ["Riesgo aceptado", (f) => f.status === "accepted"], all: ["Todos", () => true] };

function renderFindings() {
  const create = () => h("button", { class: "primary", type: "button", onclick: () => editFinding(null) }, icon("plus"), "Nuevo hallazgo");
  if (!project.findings.length) {
    return [h("section", { class: "panel" }, empty("alert", "Todavía no hay hallazgos", "Registra aquí cada vulnerabilidad y enlaza las ejecuciones que la demuestran.", create()))];
  }
  const list = h("div"), filters = h("div");
  const update = () => {
    const hits = project.findings.filter((f) => matches(found.query, f.title, f.affected, f.description));
    fill(filters, chips("Estado", Object.fromEntries(Object.entries(FINDING_FILTERS).map(([key, [label, test]]) => [key, [label, hits.filter(test).length]])),
      found.status, (key) => { found.status = key; update(); }));
    const shown = hits.filter(FINDING_FILTERS[found.status][1]);
    fill(list, shown.length ? Object.keys(SEVERITY).map((severity) => {
      const group = shown.filter((f) => f.severity === severity);
      return group.length > 0 && fold("findings-" + severity, true, [badge(severity), h("span", { class: "grow" }), h("span", { class: "count" }, String(group.length))],
        group.map(findingRow), { class: "panel flush" });
    }) : h("section", { class: "panel" }, empty("search", "Ningún hallazgo coincide", "Cambia la búsqueda o el filtro.")));
  };
  update();
  return [h("div", { class: "toolbar" }, searchBox("Buscar en los hallazgos", found.query, (value) => { found.query = value; update(); }), create()), filters, list];
}

const findingRow = (f) => h("div", { class: "result" }, h("button", { type: "button", class: "grow open", "data-key": "finding-" + f.id, onclick: () => editFinding(f) },
  h("span", { class: "title" }, f.title), h("span", { class: "muted small clip" }, lines(f.affected).join(", ") || "Sin activos indicados")),
h("span", { class: "muted small" }, [f.cvss_score === null ? null : "CVSS " + f.cvss_score.toFixed(1), plural(f.evidence.length, "evidencia", "evidencias")].filter(Boolean).join(" · ")),
h("span", { class: "tag" + (f.status === "fixed" ? " good" : "") }, STATE[f.status]));

function editFinding(existing, draft) {
  const f = existing || { title: "", severity: "medium", status: "open", cvss_vector: "", affected: "", description: "", impact: "", remediation: "", references: "", evidence: [], ...draft };
  const text = (key, props) => h(props ? "input" : "textarea", { value: f[key], ...props });
  const parts = { title: text("title", { required: true, maxlength: 200 }), affected: text("affected"), description: text("description"),
    impact: text("impact"), remediation: text("remediation"), references: text("references") };
  const status = h("select", { value: f.status }, options(STATE)), severity = h("select", { value: f.severity }, options(SEVERITY));
  const current = Object.fromEntries(f.cvss_vector.split("/").slice(1).map((p) => p.split(":")));
  const metrics = Object.entries(CVSS).map(([key, [label, values]]) => [key, label,
    h("select", { value: current[key] || "" }, h("option", { value: "" }, "—"), options(values))]);
  const manual = field("Severidad (sin CVSS)", severity);
  const sync = () => { manual.hidden = metrics.some(([, , s]) => s.value); };
  metrics.forEach(([, , s]) => s.addEventListener("change", sync));
  sync();
  const boxes = project.evidence.map((e, i) => {
    const box = h("input", { type: "checkbox", value: e.task_id });
    box.checked = f.evidence.includes(e.task_id);
    const task = taskById(e.task_id);
    return [box, `E-${String(i + 1).padStart(2, "0")} · ${e.title || (task ? task.title : e.task_id)}`];
  });
  openDialog(h("h2", {}, existing ? "Editar hallazgo" : "Nuevo hallazgo"), h("form", { onsubmit: act(async () => {
    const values = metrics.map(([key, , s]) => [key, s.value]);
    const filled = values.filter(([, v]) => v).length;
    if (filled && filled < values.length) throw new Error("Completa las ocho métricas de CVSS o deja todas vacías.");
    await post("finding", { id: f.id, ...Object.fromEntries(Object.entries(parts).map(([k, v]) => [k, v.value])),
      status: status.value, severity: severity.value, cvss_vector: filled ? "CVSS:3.1/" + values.map((v) => v.join(":")).join("/") : "",
      evidence: boxes.filter(([b]) => b.checked).map(([b]) => b.value) });
    closeDialog(); render();
  }) }, field("Título", parts.title), h("div", { class: "grid" }, field("Estado", status), manual),
  h("h3", {}, "CVSS v3.1"), h("div", { class: "grid" }, metrics.map(([, label, s]) => field(label, s))),
  field("Activos afectados (uno por línea)", parts.affected), field("Descripción", parts.description), field("Impacto", parts.impact),
  field("Recomendación", parts.remediation), field("Referencias (una por línea)", parts.references),
  h("h3", {}, "Evidencias"), boxes.length ? h("div", { class: "checks" }, boxes.map(([b, label]) => h("label", {}, b, h("span", {}, label))))
    : h("p", { class: "muted small" }, "Añade resultados al informe para poder enlazarlos."),
  h("div", { class: "row end" }, existing && h("button", { type: "button", onclick: act(async () => {
    if (!confirm("¿Eliminar este hallazgo? No se puede deshacer.")) return;
    await post("finding-delete", { id: f.id }); closeDialog(); render(); }) }, "Eliminar"),
  h("button", { type: "button", onclick: dismissDialog }, "Cancelar"), h("button", { class: "primary" }, "Guardar"))));
}

// ── Report ──────────────────────────────────────────────────────────────────

function renderReport() {
  const move = (e, step) => act(async () => { await post("evidence-move", { task_id: e.task_id, step }); render(); });
  const d = project.details;
  const area = (key) => h("textarea", { class: "tall", value: d[key] });
  const texts = { executive_summary: area("executive_summary"), methodology: area("methodology"), limitations: area("limitations"), conclusion: area("conclusion") };
  const section = (key, title, hint) => fold(`text-${project.id}-${key}`, false, [h("strong", {}, title), h("span", { class: "muted small grow clip" }, hint),
    d[key] ? h("span", { class: "tag good" }, "Escrito") : h("span", { class: "tag" }, "Vacío")], (texts[key].setAttribute("aria-label", title), texts[key]));
  const url = `/api/projects/${project.id}/report`;
  return [
    h("section", { class: "panel" }, h("div", { class: "row" }, h("h2", { class: "grow" }, "Informe"),
      h("a", { class: "button", href: url + "?download=1", onclick: warnUnsaved }, "Descargar HTML"),
      h("a", { class: "button", href: url, target: "_blank", rel: "noopener", onclick: warnUnsaved }, "Abrir informe")),
    h("p", { class: "muted" }, "Para el PDF: abre el informe e imprime con “Guardar como PDF”, tamaño A4."),
    project.pending.length ? fold("pending-" + project.id, project.pending.length <= 5, [h("strong", { class: "grow" }, "Antes de entregarlo"),
      h("span", { class: "count" }, plural(project.pending.length, "pendiente", "pendientes"))], h("ul", {}, project.pending.map((p) => h("li", {}, p))))
      : h("p", { class: "good" }, "No falta ningún dato.")),
    fold("report-evidence", project.evidence.length <= 10, [h("strong", { class: "grow" }, "Evidencias incluidas"), h("span", { class: "count" }, String(project.evidence.length))], project.evidence.length ? project.evidence.map((e, i) => {
      const task = taskById(e.task_id);
      return h("div", { class: "item" }, h("span", { class: "badge" }, `E-${String(i + 1).padStart(2, "0")}`),
        h("div", { class: "grow" }, h("h3", {}, e.title || (task ? task.title : e.task_id)), h("code", {}, task ? task.command : "Tarea no disponible"),
          h("span", { class: "muted small" }, `Líneas ${e.first} a ${e.last}`)),
        h("button", { type: "button", "aria-label": "Subir", disabled: i === 0, onclick: move(e, -1) }, "↑"),
        h("button", { type: "button", "aria-label": "Bajar", disabled: i === project.evidence.length - 1, onclick: move(e, 1) }, "↓"),
        h("button", { type: "button", onclick: act(() => openOutput(e.task_id)) }, "Editar"));
    }) : h("p", { class: "muted" }, "Abre un resultado y pulsa “Añadir al informe”."), { class: "panel" }),
    h("section", { class: "panel" }, h("h2", {}, "Textos"), form("texts", "Textos guardados", () => saveDetails(texts),
    section("executive_summary", "Resumen ejecutivo", "Para dirección, sin tecnicismos."), section("methodology", "Metodología", "Qué se probó y cómo."),
    section("limitations", "Limitaciones", "Qué no se pudo probar y por qué."), section("conclusion", "Conclusiones", "Estado general y próximos pasos."),
    h("p", { class: "muted small" }, "Separa párrafos con una línea en blanco. Las líneas que empiezan por “- ” forman una lista."),
    h("button", { class: "primary" }, "Guardar textos")))];
}

function warnUnsaved(event) {
  if (unsaved()) { event.preventDefault(); toast("Guarda los textos antes de generar el informe."); }
}

// ── Project details and scope ───────────────────────────────────────────────

function renderSetup() {
  const d = project.details, s = project.scope;
  const text = (key, props) => h("input", { value: d[key], ...props });
  const parts = { client: text("client", { required: true }), name: text("name", { required: true }), company: text("company"), tester: text("tester"),
    contact: text("contact"), classification: text("classification"), version: text("version"),
    started_on: text("started_on", { type: "date" }), ended_on: text("ended_on", { type: "date" }) };
  const labels = { client: "Cliente", name: "Nombre del proyecto", company: "Tu empresa", tester: "Auditor", contact: "Contacto",
    classification: "Clasificación del documento", version: "Versión del informe", started_on: "Inicio", ended_on: "Fin" };
  const area = (value, placeholder) => h("textarea", { value: value.join("\n"), placeholder, spellcheck: "false" });
  const networks = area(s.targets, "203.0.113.10\n203.0.113.0/28"), domains = area(s.domains, "cliente.example\n*.cliente.example");
  const bssids = area(s.bssids, "02:00:00:00:00:01"), vpn = h("input", { value: s.vpn_interface, placeholder: "tun0" });
  const local = s.expires_at && new Date(s.expires_at);
  const day = local ? [local.getFullYear(), local.getMonth() + 1, local.getDate()].map((n) => String(n).padStart(2, "0")).join("-") : "";
  const expires = h("input", { type: "date", required: true, value: day });
  return [
    h("section", { class: "panel" }, h("h2", {}, "Alcance autorizado"),
      h("p", { class: s.problem ? "bad" : "good" }, s.problem || "Vigente. Se comprueba en cada ejecución."),
      form("scope", "Alcance guardado", async () => {
        await post("scope", { targets: lines(networks.value), domains: lines(domains.value), bssids: lines(bssids.value),
          vpn_interface: vpn.value.trim(), expires_at: new Date(expires.value + "T23:59:59").toISOString() });
        await reloadState();
      }, h("p", { class: "muted small" }, "Incluye solo lo que el cliente autorizó por escrito. “cliente.example” cubre ese nombre; “*.cliente.example”, sus subdominios."),
      h("div", { class: "grid" }, field("IP y redes (una por línea)", networks), field("Dominios (uno por línea)", domains), field("BSSID Wi-Fi (opcional)", bssids)),
      h("div", { class: "grid" }, field("Autorizado hasta (incluido)", expires), field("Interfaz VPN (opcional)", vpn)),
      h("button", { class: "primary" }, "Guardar alcance"))),
    h("section", { class: "panel" }, h("h2", {}, "Datos del informe"), form("details", "Datos guardados", async () => {
      await saveDetails(parts);
      await reloadState();
    }, h("div", { class: "grid" }, Object.entries(parts).map(([k, v]) => field(labels[k], v))), h("button", { class: "primary" }, "Guardar datos"))),
    h("section", { class: "panel row" }, h("div", { class: "grow" }, h("h2", {}, "Copia de seguridad"),
      h("p", { class: "muted" }, "Guarda el proyecto completo en un archivo, para recuperarlo aquí o en otro equipo.")),
    h("button", { type: "button", onclick: () => saveCopy([ownSummary()], `«${project.details.name}»`) }, "Guardar copia…")),
    h("section", { class: "panel row" }, h("div", { class: "grow" }, h("h2", {}, project.archived ? "Proyecto archivado" : "Archivar proyecto"),
      h("p", { class: "muted" }, "Un proyecto archivado sale de la lista principal. No se borra nada y puedes recuperarlo cuando quieras.")),
    h("button", { type: "button", onclick: act(() => setArchived([ownSummary()], !project.archived)) }, project.archived ? "Sacar del archivo" : "Archivar")),
    h("section", { class: "panel row" }, h("div", { class: "grow" }, h("h2", {}, "Eliminar proyecto"),
      h("p", { class: "muted" }, "Borra para siempre sus pruebas, resultados, hallazgos e informes guardados.")),
    h("button", { type: "button", class: "bad", onclick: () => confirmDelete(project.details.name, [ownSummary()]) }, "Eliminar…"))];
}

// ── Start ───────────────────────────────────────────────────────────────────

async function start() {
  const token = location.hash.match(/^#token=([\w-]+)$/);
  if (token) {
    history.replaceState(null, "", "/");
    await api("login", { token: token[1] });
  }
  [state, catalog] = await Promise.all([api("state"), api("catalog")]);
  window.addEventListener("hashchange", () => {
    // A new address pasted over an open panel carries a new token.
    if (location.hash.startsWith("#token=")) location.reload();
    else if (leave()) route().catch((error) => toast(error.message));
    else { // the Back button changed the address and the title of the tab, but the page stays
      history.pushState(null, "", "/" + route.shown);
      document.title = "";
      renderTree();
    }
  });
  window.addEventListener("beforeunload", (event) => { if (unsaved()) event.preventDefault(); });
  document.addEventListener("visibilitychange", () => { if (!document.hidden) pulse(); });
  renderSide();
  await route();
}

start().catch((error) => fill($("main"), h("div", { class: "panel" }, h("h2", {}, "No se pudo abrir el panel"),
  h("p", {}, error.status === 401 ? "Abre la dirección completa que aparece en la terminal al iniciar el panel." : error.message))));
