// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"use strict";
// Home page: how everything is now, and what was done, when and for whom.

const PERIODS = { 30: "30 días", 90: "90 días", 365: "12 meses" };
const PHASE = { recon: "Reconocimiento", scan: "Escaneo", enum: "Enumeración", vuln: "Vulnerabilidades", exploit: "Explotación", post: "Post-explotación" };
const past = { data: null, period: "30", client: "", groups: 6 };

// ── Charts ──────────────────────────────────────────────────────────────────

function hideTip() { $("tip").hidden = true; }
function showTip(node, ...content) {
  const tip = $("tip"), at = node.getBoundingClientRect();
  tip.replaceChildren(...flat(content));
  tip.hidden = false;
  const size = tip.getBoundingClientRect();
  tip.style.left = Math.max(8, Math.min(at.left + at.width / 2 - size.width / 2, innerWidth - size.width - 8)) + "px";
  tip.style.top = Math.max(8, at.top - size.height - 8) + "px";
}

// The next round number with a whole half, for the lines of the axis.
function roundUp(value) {
  for (let unit = 1; ; unit *= 10) for (const step of [2, 3, 4, 5, 6, 8, 10]) if (value <= step * unit && step * unit % 2 === 0) return step * unit;
}

// Columns: [{ value, mark (under the axis), tip }]. The pointer or the arrow keys show the detail of each one.
function columnChart(label, items) {
  const top = roundUp(Math.max(...items.map((item) => item.value)));
  const columns = items.map((item) => {
    const mark = h("i");
    mark.style.height = 100 * item.value / top + "%";
    return h("span", { class: "column" }, h("span", { class: "slot" }, item.value > 0 && mark), h("small", {}, item.mark));
  });
  let at = -1;
  const point = (i) => {
    if (i === at) return;
    columns[at]?.classList.remove("on");
    at = i;
    if (i < 0) return hideTip();
    columns[i].classList.add("on");
    showTip(columns[i], items[i].tip);
  };
  const plot = h("div", { class: "columns", tabindex: 0, role: "group", "aria-label": `${label}. Usa las flechas para recorrerla.`,
    onpointermove: (event) => { const box = plot.getBoundingClientRect(); point(Math.max(0, Math.min(items.length - 1, Math.floor((event.clientX - box.left) / box.width * items.length)))); },
    onpointerleave: () => point(-1), onblur: () => point(-1),
    onkeydown: (event) => {
      const step = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
      if (!step) return;
      event.preventDefault();
      point(at < 0 ? items.length - 1 : Math.max(0, Math.min(items.length - 1, at + step)));
    } }, columns);
  return h("div", { class: "chart" }, h("div", { class: "axis", "aria-hidden": "true" }, [top, top / 2, 0].map((n) => h("span", {}, String(n)))), plot);
}

// Rows with their number at the end of the bar: [name, value, class?].
function barChart(items) {
  const top = Math.max(1, ...items.map(([, value]) => value));
  return h("ul", { class: "bars" }, items.map(([name, value, level]) => {
    const mark = h("i", { class: level });
    mark.style.width = `calc((100% - 42px) * ${value / top})`;
    return h("li", { class: value ? null : "none" }, h("span", { class: "clip", title: name }, name), h("span", { class: "track" }, value > 0 && mark, String(value)));
  }));
}

// ── Now ─────────────────────────────────────────────────────────────────────

// Opens the list of projects with one of its filters.
function listProjects(filter, sort) {
  Object.assign(home, { query: "", filter, sort: sort || home.sort });
  visit("#/projects");
}

function nowTiles(active) {
  const open = openTotal(active), total = Object.values(open).reduce((a, b) => a + b, 0), urgent = (open.critical || 0) + (open.high || 0);
  const live = state.projects.reduce((n, p) => n + p.running, 0), scopes = active.filter(FILTERS.scope[1]).length;
  const tile = (value, label, detail, level, run) => h("button", { type: "button", class: "tile " + (level || ""), "data-key": "tile-" + label, onclick: run },
    h("span", {}, label), h("strong", {}, String(value)), h("span", { class: "small" }, detail));
  return h("div", { class: "tiles" },
    tile(active.length, "Proyectos activos", `de ${plural(byClient(active).length, "cliente", "clientes")}`, "", () => listProjects("active")),
    tile(live, "Pruebas en marcha", live ? "ahora mismo" : "nada en ejecución", live && "run", () => listProjects(live ? "running" : "active", "recent")),
    tile(total, "Hallazgos abiertos", urgent ? `${plural(urgent, "crítico o alto", "críticos o altos")}` : "ninguno crítico ni alto", urgent && "bad", () => listProjects("active", "severity")),
    tile(scopes, "Alcances por revisar", scopes ? "vencidos, por vencer o sin definir" : "todos vigentes", scopes && "warn", () => listProjects(scopes ? "scope" : "active")));
}

const recentCard = (p) => h("div", { class: "panel card" }, h("div", { class: "row nowrap" },
  h("div", { class: "grow clip" }, link(`#/${p.id}/tests`, { class: "cover", title: p.name, "data-key": "card-" + p.id }, p.name), h("div", { class: "muted small clip" }, p.client)), projectMenu(p)),
h("div", { class: "muted small" }, [ago(p.last_activity), plural(p.tasks, "prueba", "pruebas"), plural(p.findings, "hallazgo", "hallazgos")].join(" · ")),
h("div", { class: "row" }, runningPill(p.running), scopePill(p.scope), severitySummary(p.open)));

// What the operator should look at, the most serious first.
function attention(active) {
  const items = [];
  for (const p of active) {
    const scope = scopeState(p.scope), urgent = ["critical", "high"].filter((key) => p.open[key]);
    if (scope.level !== "good") items.push([scope.level === "bad" ? 0 : p.scope.expires_at ? 2 : 3, scope.level, scope.text, p, "setup"]);
    if (urgent.length) items.push([p.open.critical ? 1 : 2, "bad", urgent.map((key) => plural(p.open[key], ...SEVERITY_MANY[key])).join(" y ") + " sin corregir", p, "findings"]);
  }
  items.sort((a, b) => a[0] - b[0]);
  return h("section", { class: "panel" }, h("h2", {}, "Requiere tu atención"),
    items.length ? items.slice(0, 5).map(([, level, text, p, key]) => link(`#/${p.id}/${key}`, { class: "entry", "data-key": `look-${key}-${p.id}` },
      h("span", { class: level }, icon(level === "bad" ? "alert" : "clock")), h("span", { class: "grow clip" }, text, h("span", { class: "muted small clip" }, `${p.client} · ${p.name}`)), icon("chevron")))
      : empty("check", "Todo en orden", "Los alcances están vigentes y no hay hallazgos graves abiertos."),
    items.length > 5 && h("button", { type: "button", class: "link", onclick: () => listProjects("active", "severity") }, `Ver ${items.length - 5} más`));
}

function severityPanel(active) {
  const open = openTotal(active), ids = new Set(active.map((p) => p.id)), own = past.data.findings.filter((f) => ids.has(f.project));
  const count = (status) => own.filter((f) => f.status === status).length, name = new Map(active.map((p) => [p.id, `${p.client} · ${p.name}`]));
  const latest = own.filter((f) => f.status === "open" && f.created_at).sort((a, b) => b.created_at.localeCompare(a.created_at)).slice(0, 3);
  return h("section", { class: "panel" }, h("h2", {}, "Hallazgos abiertos"),
    own.length ? [barChart(Object.entries(SEVERITY).map(([key, label]) => [label, open[key] || 0, "sev-" + key])),
      latest.length > 0 && [h("h3", { class: "sub" }, "Últimos registrados"), latest.map((f) => link(`#/${f.project}/findings`, { class: "entry", "data-key": "last-" + f.id },
        h("span", { class: "grow clip" }, f.title, h("span", { class: "muted small clip" }, name.get(f.project))), h("span", { class: "muted small" }, ago(f.created_at))))],
      h("p", { class: "muted small foot" }, `${plural(count("fixed"), "corregido", "corregidos")}${count("accepted") ? ` y ${count("accepted")} con el riesgo aceptado` : ""} en los proyectos activos.`)]
      : empty("file", "Sin hallazgos todavía", "Cuando registres uno, aquí verás cuántos quedan abiertos."));
}

function exploitedPanel() {
  const listed = past.data.cves;
  const get = (label) => h("button", { type: "button", "data-key": "cve-get", onclick: act(async () => {
    const answer = await api("cves?source=kev&refresh=1");
    await loadOverview();
    if (answer.problems.length) toast(answer.problems.join(" "));
  }) }, label);
  if (!listed) {
    return h("section", { class: "panel" }, h("h2", {}, "Vulnerabilidades explotadas"), empty("shield", "Consulta la lista de CISA",
      "Vulnerabilidades que se están usando en ataques reales, con las pruebas que Netspion puede lanzar. No se envía nada de tus clientes.", get("Obtener la lista")));
  }
  return h("section", { class: "panel" }, h("h2", {}, "Explotadas que puedes probar"),
    listed.items.map((v) => h("button", { type: "button", class: "entry", "data-key": "kev-" + v.id, onclick: () => openCve(v) },
      h("span", { class: "grow clip" }, v.title || v.id, h("span", { class: "muted small clip" }, `${v.id} · ${cveTools(v).join(" y ")}`)), cveBadge(v))),
    !listed.items.length && h("p", { class: "muted" }, "Ninguna tiene una prueba automática."),
    h("p", { class: "muted small foot" }, `CISA añadió ${listed.recent} en los últimos 30 días. Lista obtenida ${ago(listed.updated * 1000)}.`),
    h("div", { class: "row" }, h("button", { type: "button", onclick: () => {
      Object.assign(cve, { source: "kev", query: "", severity: "", days: "0", testable: true, page: 0, data: null, error: "" });
      visit("#/cves");
    } }, "Ver todas"), get("Actualizar")));
}

// ── Activity ────────────────────────────────────────────────────────────────

const midnight = (moment, days = 0, months = 0) => { const d = new Date(moment); return new Date(d.getFullYear(), d.getMonth() + months, d.getDate() + days); };
const shortDay = (date) => date.toLocaleDateString("es", { day: "numeric", month: "short" });
const timeOf = (iso) => new Date(iso).toLocaleTimeString("es", { hour: "2-digit", minute: "2-digit" });

// The slices of a period, oldest first, and when the previous period of the same length began.
function slices(period) {
  const today = midnight(Date.now()), month = new Date(today.getFullYear(), today.getMonth(), 1);
  if (period === "365") {
    return { before: midnight(month, 0, -23), list: Array.from({ length: 12 }, (_, i) => { const from = midnight(month, 0, i - 11);
      return { from, to: midnight(from, 0, 1), name: from.toLocaleDateString("es", { month: "long", year: "numeric" }), mark: from.toLocaleDateString("es", { month: "short" }) }; }) };
  }
  const size = period === "90" ? 7 : 1, count = period === "90" ? 13 : 30;
  return { before: midnight(today, 1 - 2 * size * count), list: Array.from({ length: count }, (_, i) => {
    const from = midnight(today, 1 - size * (count - i)), to = midnight(from, size), last = midnight(to, -1);
    return { from, to, name: size === 1 ? from.toLocaleDateString("es", { weekday: "long", day: "numeric", month: "long" }) : `del ${shortDay(from)} al ${shortDay(last)}`,
      mark: (count - 1 - i) % (size === 1 ? 7 : 3) ? "" : shortDay(from) };
  }) };
}

// Everything that has a date, newest first: [moment, kind, project id, item].
function happened() {
  const { tasks, findings } = past.data, chosen = past.client, owner = new Map(state.projects.map((p) => [p.id, p]));
  const all = [...tasks.map((t) => [t.started_at, "task", t.project, t]),
    ...findings.flatMap((f) => [f.created_at && [f.created_at, "found", f.project, f], f.closed_at && [f.closed_at, "closed", f.project, f]]).filter(Boolean),
    ...state.projects.map((p) => [p.created_at, "created", p.id, p])];
  return all.filter(([, , id]) => !chosen || (owner.has(id) && plain(owner.get(id).client) === chosen))
    .map(([moment, ...rest]) => [new Date(moment), ...rest]).sort((a, b) => b[0] - a[0]);
}

const spent = (ms) => ms < 3600000 ? `${Math.round(ms / 60000)} min` : `${(ms / 3600000).toLocaleString("es", { maximumFractionDigits: ms < 36000000 ? 1 : 0 })} h`;
const tally = (items, key) => Object.entries(items.reduce((all, item) => { all[key(item)] = (all[key(item)] || 0) + 1; return all; }, {})).sort((a, b) => b[1] - a[1]);
const outcome = (tasks) => ["completed", "failed", "terminated", "running", "unknown"].map((status) => [status, tasks.filter((t) => t.status === status).length]).filter(([, n]) => n);
const OUTCOME = { completed: ["completada", "completadas"], failed: ["con error", "con error"], terminated: ["detenida", "detenidas"], running: ["en marcha", "en marcha"], unknown: ["sin datos", "sin datos"] };

function activityPanel(events, period) {
  const { list, before } = slices(period), from = list[0].from, now = events.filter(([when]) => when >= from);
  const of = (kind, items) => items.filter((e) => e[1] === kind).map((e) => e[3]), tasks = of("task", now), recorded = of("found", now);
  const previous = of("task", events.filter(([when]) => when >= before && when < from)).length, change = tasks.length - previous;
  const rows = list.map((slice) => { const here = now.filter(([when]) => when >= slice.from && when < slice.to); return { ...slice, tasks: of("task", here), found: of("found", here).length }; });
  const time = tasks.reduce((sum, t) => sum + (t.ended_at ? Math.max(0, new Date(t.ended_at) - new Date(t.started_at)) : 0), 0);
  const fact = (value, label, detail) => h("div", {}, h("strong", {}, String(value)), h("span", { class: "muted small" }, label), detail && h("span", { class: "muted small" }, detail));
  return h("section", { class: "panel" }, h("h2", {}, "Pruebas lanzadas"),
    h("div", { class: "facts" }, fact(tasks.length, "pruebas", previous > 0 && !past.data.older && (change ? `${Math.abs(change)} ${change > 0 ? "más" : "menos"} que en el periodo anterior` : "igual que en el periodo anterior")),
      fact(recorded.length, recorded.length === 1 ? "hallazgo registrado" : "hallazgos registrados"), fact(spent(time), "de herramientas en marcha")),
    columnChart("Pruebas lanzadas en el periodo", rows.map((row) => ({ value: row.tasks.length, mark: row.mark, tip: [h("div", { class: "small" }, row.name),
      h("div", {}, h("strong", {}, plural(row.tasks.length, "prueba", "pruebas"))), outcome(row.tasks).map(([status, n]) => h("div", { class: "small" }, `${n} ${OUTCOME[status][n === 1 ? 0 : 1]}`)),
      row.found > 0 && h("div", { class: "small" }, plural(row.found, "hallazgo registrado", "hallazgos registrados"))] }))),
    fold("activity-table", false, [h("span", { class: "muted small" }, "Ver los datos en una tabla")], h("table", {}, h("thead", {}, h("tr", {}, ["Fecha", "Pruebas", "Con error", "Hallazgos"].map((t) => h("th", { scope: "col" }, t)))),
      h("tbody", {}, rows.filter((row) => row.tasks.length || row.found).reverse().map((row) => h("tr", {}, h("th", { scope: "row" }, row.name),
        [row.tasks.length, row.tasks.filter((t) => t.status === "failed").length, row.found].map((n) => h("td", {}, String(n)))))))));
}

function usagePanels(events, period) {
  const tasks = events.filter(([when, kind]) => kind === "task" && when >= slices(period).list[0].from).map((e) => e[3]);
  if (!tasks.length) return null;
  const byPhase = Object.fromEntries(tally(tasks, (t) => t.phase)), tools = tally(tasks, (t) => t.tool);
  return [h("section", { class: "panel" }, h("h2", {}, "Por fase"), barChart([...Object.entries(PHASE).filter(([key]) => key !== "post" || byPhase[key]).map(([key, label]) => [label, byPhase[key] || 0]),
    ...(byPhase[""] ? [["Otras", byPhase[""]]] : [])])),
  h("section", { class: "panel" }, h("h2", {}, "Herramientas más usadas"), barChart(tools.slice(0, 7)),
    tools.length > 7 && h("p", { class: "muted small foot" }, `Y ${plural(tools.length - 7, "herramienta", "herramientas")} más.`))];
}

// ── History ─────────────────────────────────────────────────────────────────

const EVENT = { found: ["alert", "Hallazgo registrado"], closed: ["check", "Hallazgo cerrado"], created: ["folder", "Proyecto creado"] };

function eventRow([when, kind, id, item]) {
  const task = kind === "task", known = state.projects.some((p) => p.id === id);
  const open = { task: () => openProject(id, "results", () => busy(() => openOutput(item.id)).catch((error) => toast(error.message))), created: () => visit(`#/${id}/tests`) }[kind] || (() => visit(`#/${id}/findings`));
  const body = [task ? statusMark(item.status) : h("span", { class: "status" }, icon(EVENT[kind][0])),
    h("span", { class: "grow clip" }, task ? item.title : EVENT[kind][1], !task && kind !== "created" && h("span", { class: "muted" }, " · " + item.title)),
    kind === "found" && badge(item.severity), task && (item.status === "running" ? clock(item.started_at) : item.ended_at && h("span", { class: "muted small" }, lasted(item.started_at, item.ended_at))),
    h("span", { class: "muted small clock" }, timeOf(when))];
  return known ? h("button", { type: "button", class: "entry", "data-key": `event-${kind}-${item.id}`, onclick: open }, body) : h("div", { class: "entry" }, body);
}

// One folder for each project and day: a phase launches many tests at once.
function historyPanel(events, period) {
  const from = slices(period).list[0].from, groups = [], owner = new Map(state.projects.map((p) => [p.id, p])), today = midnight(Date.now());
  for (const event of events) {
    if (event[0] < from) break;
    const day = +midnight(event[0]), id = event[2];
    let group = groups.findLast((g) => g.day === day && g.id === id);
    if (!group) groups.push(group = { day, id, events: [] });
    group.events.push(event);
  }
  const dayName = (day) => day === +today ? "Hoy" : day === +midnight(today, -1) ? "Ayer" : new Date(day).toLocaleDateString("es", { weekday: "long", day: "numeric", month: "long", year: day < +new Date(today.getFullYear(), 0, 1) ? "numeric" : undefined });
  const summary = (g) => {
    const of = (kind) => g.events.filter((e) => e[1] === kind).length, failed = g.events.filter((e) => e[1] === "task" && e[3].status === "failed").length;
    return [of("task") && plural(of("task"), "prueba", "pruebas") + (failed ? ` (${failed} con error)` : ""), of("found") && plural(of("found"), "hallazgo", "hallazgos"),
      of("closed") && plural(of("closed"), "cerrado", "cerrados"), of("created") && "proyecto creado"].filter(Boolean).join(" · ");
  };
  let last = null;
  return h("section", { class: "panel" }, h("h2", {}, "Historial"),
    groups.length ? groups.slice(0, past.groups).map((g, i) => {
      const p = owner.get(g.id), heading = g.day !== last && h("h3", { class: "sub day" }, dayName(last = g.day));
      return [heading, fold(`history-${g.day}-${g.id}`, i === 0, [p ? icon("folder") : icon("tune"), h("span", { class: "grow clip" }, h("strong", {}, p ? p.name : "Consola, sin proyecto"), p && h("span", { class: "muted small" }, "  " + p.client)),
        h("span", { class: "muted small" }, summary(g))], g.events.map(eventRow), { class: "day-group" })];
    }) : empty("clock", "Nada en este periodo", "Elige un periodo más largo u otro cliente."),
    groups.length > past.groups && h("button", { type: "button", "data-key": "history-more", onclick: () => { past.groups += 10; fillHistory(); } }, "Ver más"),
    past.data.older && h("p", { class: "muted small foot" }, "Se muestran las últimas 5000 pruebas."));
}

// ── The page ────────────────────────────────────────────────────────────────

function renderHome() {
  const none = !state.projects.length;
  fill($("main"), topbar(), h("div", { class: "head" }, h("h1", { class: "grow" }, "Inicio"),
    !none && copiesMenu(), !none && h("button", { class: "primary", type: "button", onclick: () => newProject() }, icon("plus"), "Nuevo proyecto")),
  temporaryNotice(), none && firstProject(), h("div", { id: "home-now" }, !past.data && skeleton()), h("div", { id: "home-history" }));
  fillHome();
  loadOverview().catch((error) => toast(error.message));
}

async function loadOverview() {
  past.data = await busy(() => api("overview"));
  fillHome();
}

function fillHome() {
  if (!$("home-now") || !past.data) return;
  const active = state.projects.filter((p) => !p.archived).sort(SORTS.recent[1]);
  hideTip();
  fill($("home-now"), active.length > 0 && [nowTiles(active), h("div", { class: "row title" }, h("h2", { class: "grow" }, "Proyectos recientes"),
    active.length > 3 && link("#/projects", { class: "small", "data-key": "all-projects" }, "Ver todos")), h("div", { class: "board" }, active.slice(0, 3).map(recentCard))],
    h("div", { class: "board" }, active.length > 0 && [attention(active), severityPanel(active)], exploitedPanel()));
  fillHistory();
}

function fillHistory() {
  const box = $("home-history"), events = happened();
  hideTip();
  if (!past.data.tasks.length && !state.projects.length) return fill(box);
  const again = (change) => { Object.assign(past, change, { groups: 6 }); fillHistory(); };
  const clients = byClient(state.projects).sort(alphabetical);
  fill(box, h("div", { class: "head" }, h("h2", { class: "grow" }, "Actividad"),
    clients.length > 1 && h("select", { "aria-label": "Cliente", "data-key": "history-client", value: past.client, onchange: (event) => again({ client: event.target.value }) },
      h("option", { value: "" }, "Todos los clientes"), clients.map((c) => h("option", { value: c.key }, c.name))),
    chips("Periodo", Object.fromEntries(Object.entries(PERIODS).map(([key, label]) => [key, [label]])), past.period, (period) => again({ period }))),
  h("div", { class: "cols" }, h("div", {}, activityPanel(events, past.period), historyPanel(events, past.period)), h("div", {}, usagePanels(events, past.period))));
}
