"use strict";
// Everything is built with DOM nodes and textContent: tool output is untrusted.

const $ = (id) => document.getElementById(id);
const SEVERITY = { critical: "Crítica", high: "Alta", medium: "Media", low: "Baja", info: "Informativa" };
const STATE = { open: "Abierto", fixed: "Corregido", accepted: "Riesgo aceptado" };
const STATUS = { running: "En ejecución", completed: "Completada", failed: "Con error", terminated: "Detenida", unknown: "Desconocido" };
const TABS = { tests: "Pruebas", findings: "Hallazgos", report: "Informe", setup: "Proyecto y alcance" };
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

let state = null, catalog = null, project = null, tab = "tests", dirty = false, timer = 0, filter = "";
const targets = {}; // per project: target, profile and phase chosen in Tests

// ── Helpers ─────────────────────────────────────────────────────────────────

function h(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key === "class") node.className = value;
    else if (key === "value") node.value = value;
    else node.setAttribute(key, value === true ? "" : value);
  }
  fill(node, ...children);
  if (tag === "select" && props && props.value !== undefined) node.value = props.value;
  return node;
}

function fill(node, ...children) {
  node.replaceChildren(...children.flat(3).filter((c) => c !== null && c !== undefined && c !== false));
}

function toast(message) {
  $("toast").textContent = message;
  $("toast").classList.add("show");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => $("toast").classList.remove("show"), Math.min(12000, 3000 + message.length * 40));
}

async function api(path, body) {
  const options = body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json", "X-Netspion": "1" }, body: JSON.stringify(body) };
  let response;
  try { response = await fetch("/api/" + path, options); } catch { throw new Error("El panel no responde. ¿Sigue abierto en la terminal?"); }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw Object.assign(new Error(data.error || "Error " + response.status), { status: response.status });
  return data;
}

// Runs an action from a button: blocks double clicks and shows any error.
const act = (work) => async (event) => {
  event.preventDefault();
  const button = event.submitter || event.currentTarget;
  button.disabled = true;
  try { await work(); } catch (error) { toast(error.message); } finally { button.disabled = false; }
};

const field = (label, control) => h("label", {}, h("span", {}, label), control);
const lines = (text) => text.split("\n").map((s) => s.trim()).filter(Boolean);
const when = (iso) => new Date(iso).toLocaleString("es", { dateStyle: "short", timeStyle: "medium" });
const options = (map) => Object.entries(map).map(([value, label]) => h("option", { value }, label));
const post = async (operation, body) => { project = await api(`projects/${project.id}/${operation}`, body); };
const leave = () => !dirty || confirm("Hay cambios sin guardar. ¿Descartarlos?");
const badge = (severity) => h("span", { class: "badge sev-" + severity }, SEVERITY[severity]);

function form(onsubmit, ...children) {
  return h("form", { oninput: () => { dirty = true; }, onsubmit: act(async () => { await onsubmit(); dirty = false; }) }, children);
}

// ── Navigation ──────────────────────────────────────────────────────────────

function renderSide() {
  fill($("side"), h("p", { class: "brand" }, "Netspion"),
    ...state.projects.map((p) => h("a", { href: `#/${p.id}/tests`, "aria-current": project && project.id === p.id ? "page" : null,
      onclick: (event) => { if (leave()) dirty = false; else event.preventDefault(); } },
      p.name, h("small", {}, p.client))),
    h("button", { type: "button", onclick: newProject }, "Nuevo proyecto"));
}

async function route() {
  const [, id, wanted] = location.hash.split("/");
  if (!id) { project = null; clearTimeout(timer); state = await api("state"); renderSide(); return renderHome(); }
  try { project = await api("projects/" + id); } catch (error) { toast(error.message); location.hash = ""; return; }
  tab = TABS[wanted] ? wanted : "tests";
  dirty = false;
  renderSide();
  render();
}

function render() {
  const body = { tests: renderTests, findings: renderFindings, report: renderReport, setup: renderSetup }[tab]();
  fill($("main"), h("h1", {}, project.details.name), h("p", { class: "muted" }, project.details.client),
    h("nav", {}, Object.entries(TABS).map(([key, label]) => h("button", {
      type: "button", "aria-current": key === tab ? "page" : null, onclick: () => go(key) }, label))), ...body);
  schedule();
}

function go(key) { if (leave()) { dirty = false; location.hash = `#/${project.id}/${key}`; } }

function renderHome() {
  fill($("main"), h("h1", {}, "Proyectos"),
    h("p", { class: "muted" }, "Cada proyecto reúne el alcance, las pruebas, los hallazgos y el informe de un cliente."),
    state.temporary && h("div", { class: "panel notice" }, h("h2", {}, "Los resultados están en una carpeta temporal"),
      h("p", {}, `${state.results_root} puede borrarse al reiniciar. Para trabajo con clientes, define NETSPION_RESULTS_DIR `
        + "en una carpeta permanente y vuelve a abrir el panel.")),
    h("div", { class: "panel" }, state.projects.length ? state.projects.map((p) => h("div", { class: "item" },
      h("div", { class: "grow" }, h("h3", {}, p.name), h("div", { class: "muted small" }, `${p.client} · creado ${when(p.created_at)}`)),
      h("span", { class: "muted small" }, `${p.findings} hallazgos`), h("a", { class: "button", href: `#/${p.id}/tests` }, "Abrir")))
      : [h("p", {}, "Todavía no hay proyectos."), h("button", { class: "primary", type: "button", onclick: newProject }, "Crear el primero")]));
}

function openDialog(...children) {
  fill($("dialog"), ...children);
  $("dialog").showModal();
}
const closeDialog = () => $("dialog").close();

function newProject() {
  if (!leave()) return;
  const client = h("input", { required: true, maxlength: 120 }), name = h("input", { required: true, maxlength: 120 });
  openDialog(h("h2", {}, "Nuevo proyecto"), h("form", { onsubmit: act(async () => {
    const { id } = await api("projects", { name: name.value, client: client.value });
    state = await api("state");
    dirty = false;
    closeDialog();
    location.hash = `#/${id}/setup`;
  }) }, field("Cliente", client), field("Nombre del proyecto (será el título del informe)", name),
  h("div", { class: "row end" }, h("button", { type: "button", onclick: closeDialog }, "Cancelar"), h("button", { class: "primary" }, "Crear"))));
}

// ── Tests: target, phases and launches ──────────────────────────────────────

const TARGET = { domain: "Dominio", url: "URL", network: "IP o red" };
const bare = (network) => network.replace(/\/(32|128)$/, "");
const fold = (text) => text.toLowerCase();

// Target and profile of each project while the page is open, taken from its scope.
function targetOf() {
  const s = project.scope, domain = s.domains.find((d) => !d.startsWith("*.")) || "", network = bare(s.targets[0] || "");
  const host = domain || (network.includes("/") ? "" : network.includes(":") ? `[${network}]` : network);
  return targets[project.id] ??= { domain, network, url: host && `https://${host}/`, profile: "balanced", phase: "recon" };
}
const profileOf = () => catalog.profiles.find((p) => p.name === targetOf().profile);

function paramsOf(step) {
  const target = targetOf(), profile = profileOf().values;
  return Object.fromEntries([...step.needs, ...step.accepts].map((p) => [p.name,
    p.secret ? "" : p.name in TARGET ? target[p.name].trim() : step.values[p.name] ?? profile[p.name] ?? p.default]));
}

// Why a step cannot run yet; empty when one click is enough.
function blocked(step) {
  if (step.missing.length === step.tools) return `Instala en Kali: ${step.missing.join(", ")}`;
  const params = paramsOf(step), names = [...step.needs.map((p) => p.name), ...step.requires];
  const empty = names.filter((name) => !params[name]);
  const labels = Object.fromEntries([...step.needs, ...step.accepts].map((p) => [p.name, p.label]));
  return empty.length ? `Falta: ${empty.map((name) => fold(labels[name])).join(", ")}` : "";
}
const ready = (phase) => phase.steps.filter((s) => s.auto && !blocked(s));
const request = (step, params) => ({ module: step.module, action: step.action, params: params || paramsOf(step) });

async function launch(step, params, commands) {
  const result = await api(`projects/${project.id}/run`, { ...request(step, params), commands });
  toast(result.errors.length ? result.errors.join("; ") : "Prueba iniciada");
  await refreshTasks();
}

async function enqueue(steps) {
  await post("queue", { items: steps.map((s) => request(s)) });
  toast(steps.length === 1 ? "1 prueba en marcha" : `${steps.length} pruebas en marcha, tres a la vez como máximo`);
  await refreshTasks();
}

function renderTests() {
  const launcher = h("div"), list = h("div", { id: "tasks" }), waiting = h("div", { id: "queue" });
  renderLauncher(launcher);
  const search = h("input", { type: "search", placeholder: "Filtrar por herramienta o comando", value: filter, "aria-label": "Filtrar",
    oninput: () => { filter = search.value; fillTasks(list); } });
  fillTasks(list);
  fillQueue(waiting);
  return [
    project.scope.problem && h("div", { class: "panel notice" }, h("h2", {}, "Las pruebas están bloqueadas"),
      h("p", {}, project.scope.problem), h("button", { type: "button", onclick: () => go("setup") }, "Definir alcance")),
    launcher, h("section", { class: "panel" },
      h("div", { class: "row" }, h("h2", { class: "grow" }, "Ejecuciones"),
        h("button", { type: "button", onclick: act(importTasks) }, "Importar anteriores")), waiting, search, list)];
}

function renderLauncher(box) {
  const target = targetOf(), scope = project.scope, off = Boolean(scope.problem);
  const phases = h("section", { class: "panel" }), summary = h("p", { class: "muted small" });
  const all = h("button", { type: "button", onclick: act(async () => {
    const steps = catalog.phases.slice(0, 4).flatMap(ready);
    if (!steps.length) throw new Error("No hay pruebas listas: completa el objetivo o instala las herramientas.");
    const aim = Object.keys(TARGET).map((k) => target[k]).filter(Boolean).join(", ");
    if (confirm(`Se lanzarán ${steps.length} pruebas de las fases 1 a 4 con el perfil ${profileOf().title} contra: ${aim}`)) await enqueue(steps);
  }) }, "Ejecutar fases 1 a 4");
  const update = () => { summary.textContent = profileOf().summary; all.disabled = off; renderPhases(phases, off); };
  const hints = { domain: scope.domains.filter((d) => !d.startsWith("*.")), network: scope.targets.map(bare), url: [] };
  const profile = h("select", { value: target.profile, onchange: () => { target.profile = profile.value; update(); } },
    catalog.profiles.map((p) => h("option", { value: p.name }, p.title)));
  update();
  fill(box, h("section", { class: "panel" },
    h("div", { class: "row" }, h("h2", { class: "grow" }, "Objetivo e intensidad"), all),
    h("div", { class: "grid" }, Object.entries(TARGET).map(([key, label]) => {
      const input = h("input", { value: target[key], list: hints[key].length ? "hint-" + key : null, autocomplete: "off", spellcheck: "false",
        oninput: () => { target[key] = input.value; update(); } });
      return [field(label, input), hints[key].length > 0 && h("datalist", { id: "hint-" + key }, hints[key].map((v) => h("option", { value: v })))];
    }), field("Perfil", profile)), summary), phases);
}

function renderPhases(box, off) {
  const target = targetOf(), phase = catalog.phases.find((p) => p.name === target.phase);
  const steps = ready(phase), automatic = phase.steps.some((s) => s.auto);
  fill(box, h("div", { class: "phases", role: "group", "aria-label": "Fases" }, catalog.phases.map((p) => h("button", { type: "button",
    "aria-current": p === phase ? "step" : null, onclick: () => { target.phase = p.name; renderPhases(box, off); } }, p.title))),
  h("div", { class: "row" }, h("p", { class: "grow" }, phase.goal),
    automatic && h("button", { type: "button", class: "primary", disabled: off || !steps.length, onclick: act(() => enqueue(steps)) },
      steps.length === 1 ? "Ejecutar fase (1 prueba)" : `Ejecutar fase (${steps.length} pruebas)`)),
  phase.steps.map((step) => {
    const problem = blocked(step);
    return h("div", { class: "item" }, h("div", { class: "grow" }, h("h3", {}, step.title),
      problem && h("span", { class: "bad small" }, problem + " "), step.note && h("span", { class: "muted small" }, step.note)),
    automatic && !step.auto && h("span", { class: "badge" }, "Manual"),
    h("button", { type: "button", onclick: act(() => configure(step)) }, "Configurar"),
    h("button", { type: "button", disabled: off || Boolean(problem), onclick: act(() => launch(step)) }, "Ejecutar"));
  }),
  phase.cli && h("div", { class: "cli" }, h("p", { class: "muted" }, phase.cli),
    h("code", {}, "python3 main.py"), h("code", {}, `project use ${project.id}`)),
  phase.name === "report" && h("div", { class: "row" }, h("button", { type: "button", onclick: () => go("findings") }, "Registrar hallazgos"),
    h("button", { type: "button", class: "primary", onclick: () => go("report") }, "Preparar informe")));
}

// Every parameter of one test, and the exact command, which can be edited by hand.
async function configure(step) {
  const inputs = {}, initial = paramsOf(step), id = project.id;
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
    h("div", { class: "row end" }, h("button", { type: "button", onclick: closeDialog }, "Cancelar"), run)));
}

function fillQueue(box) {
  const { waiting, errors } = project.queue;
  fill(box, waiting.length > 0 && h("div", { class: "row queue" }, h("p", { class: "grow small" }, h("strong", {}, `En espera: ${waiting.length}. `), waiting.join(" · ")),
    h("button", { type: "button", onclick: act(async () => { await post("queue-clear", {}); await refreshTasks(); }) }, "Cancelar las que esperan")),
  errors.length > 0 && h("div", { class: "queue" }, h("p", { class: "small" }, h("strong", {}, "No se pudieron lanzar")),
    h("ul", { class: "small bad" }, errors.map((e) => h("li", {}, e)))));
}

function fillTasks(list) {
  const words = filter.toLowerCase();
  const shown = project.tasks.filter((t) => t.command.toLowerCase().includes(words));
  const used = new Set(project.evidence.map((e) => e.task_id));
  fill(list, ...(shown.length ? shown.map((t) => h("div", { class: "item" },
    h("div", { class: "grow" }, h("h3", {}, t.tool, used.has(t.id) && h("span", { class: "good small" }, "  ✓ en el informe")),
      h("code", {}, t.command), h("span", { class: "muted small" }, when(t.started_at) + (t.attached ? " · importada" : ""))),
    h("span", { class: "badge" + (t.status === "failed" ? " bad" : "") }, STATUS[t.status]),
    t.status === "running" && h("button", { type: "button", onclick: act(async () => {
      await api(`projects/${project.id}/stop`, { task_id: t.id }); await refreshTasks(); }) }, "Detener"),
    h("button", { type: "button", onclick: act(() => openOutput(t.id)) }, used.has(t.id) ? "Ver / editar" : "Ver / añadir")))
    : [h("p", { class: "muted" }, project.tasks.length ? "Ninguna ejecución coincide con el filtro." : "Todavía no hay ejecuciones en este proyecto.")]));
}

async function refreshTasks() {
  const id = project && project.id;
  if (!id) return;
  const fresh = await api("projects/" + id);
  if (!project || project.id !== id) return; // the user moved on meanwhile
  project = fresh;
  if ($("tasks")) { fillTasks($("tasks")); fillQueue($("queue")); }
  schedule();
}

function schedule() {
  clearTimeout(timer);
  if (tab === "tests" && project && (project.queue.waiting.length || project.tasks.some((t) => t.status === "running"))) {
    timer = setTimeout(() => refreshTasks().catch((error) => toast(error.message)), 2500);
  }
}

async function importTasks() {
  const available = await api(`projects/${project.id}/unassigned`);
  if (!available.length) return toast("No hay ejecuciones fuera de un proyecto.");
  const boxes = available.map((t) => h("input", { type: "checkbox", value: t.id }));
  openDialog(h("h2", {}, "Importar ejecuciones anteriores"),
    h("p", { class: "muted" }, "Son tareas lanzadas sin proyecto. Comprueba que pertenezcan a este cliente."),
    h("form", { onsubmit: act(async () => {
      await post("attach", { task_ids: boxes.filter((b) => b.checked).map((b) => b.value) });
      closeDialog(); render();
    }) }, h("div", { class: "checks" }, available.map((t, i) => h("label", {}, boxes[i],
      h("span", {}, `${when(t.started_at)} · `, h("code", {}, t.command))))),
    h("div", { class: "row end" }, h("button", { type: "button", onclick: closeDialog }, "Cancelar"), h("button", { class: "primary" }, "Importar"))));
}

// ── Output viewer and evidence editor ───────────────────────────────────────

async function openOutput(id) {
  const saved = project.evidence.find((e) => e.task_id === id);
  const stream = h("select", { value: saved ? saved.stream : "stdout" }, options({ stdout: "Salida", stderr: "Errores y avisos" }));
  const first = h("input", { type: "number", min: 1, required: true, value: saved ? saved.first : 1 });
  const last = h("input", { type: "number", min: 1, required: true, value: saved ? saved.last : 60 });
  const title = h("input", { maxlength: 200, value: saved ? saved.title : "", placeholder: "Ej.: Enumeración de servicios" });
  const note = h("textarea", { value: saved ? saved.note : "", placeholder: "Qué se probó y qué demuestra este resultado" });
  const mask = h("textarea", { value: saved ? saved.mask.join("\n") : "", placeholder: "Un texto por línea" });
  const output = h("div", { class: "output", tabindex: 0, role: "region", "aria-label": "Salida de la herramienta" });
  const more = h("button", { type: "button", onclick: act(() => load(false)) }, "Cargar más líneas");
  let count = 0, touched = Boolean(saved);

  const mark = () => { for (const line of output.children) line.classList.toggle("on", +line.dataset.n >= +first.value && +line.dataset.n <= +last.value); };
  async function load(reset) {
    if (reset) { output.replaceChildren(); count = 0; }
    let data;
    try { data = await api(`projects/${project.id}/output/${id}?stream=${stream.value}&first=${count + 1}`); }
    catch (error) { if (error.status !== 404) throw error; data = { lines: [], more: false }; }
    for (const text of data.lines) output.append(h("div", { class: "line", "data-n": ++count }, text || " "));
    if (!count) output.append(h("p", { class: "muted small" }, "  Sin salida."));
    more.hidden = !data.more;
    if (!touched) last.value = Math.max(1, Math.min(count, 60));
    mark();
  }
  output.addEventListener("click", (event) => {
    const line = event.target.closest(".line");
    if (!line || String(getSelection())) return;
    touched = true;
    const n = +line.dataset.n;
    if (event.shiftKey) { if (n < +first.value) first.value = n; else last.value = n; }
    else { first.value = n; if (+last.value < n) last.value = n; }
    mark();
  });
  for (const input of [first, last]) input.addEventListener("input", () => { touched = true; mark(); });
  stream.addEventListener("change", () => load(true).catch((error) => toast(error.message)));
  await load(true);

  const others = project.evidence.filter((e) => e.task_id !== id);
  const save = act(async () => {
    const item = { task_id: id, stream: stream.value, first: +first.value, last: +last.value, title: title.value, note: note.value, mask: lines(mask.value) };
    await post("evidence", { items: saved ? project.evidence.map((e) => (e.task_id === id ? item : e)) : [...others, item] });
    closeDialog(); render(); toast("Guardado en el informe");
  });
  const task = project.tasks.find((t) => t.id === id);
  openDialog(h("h2", {}, task ? task.tool : id), task && h("code", {}, task.command),
    h("form", { onsubmit: save }, output, h("p", { class: "muted small" }, "Clic en una línea para marcar el inicio; Mayús+clic para el final."), more,
      h("div", { class: "grid" }, field("Origen", stream), field("Desde la línea", first), field("Hasta la línea", last)),
      field("Título en el informe", title), field("Comentario", note),
      field("Textos que se ocultarán en el informe (contraseñas, tokens, datos personales)", mask),
      h("div", { class: "row end" },
        saved && h("button", { type: "button", onclick: act(async () => { await post("evidence", { items: others }); closeDialog(); render(); }) }, "Quitar del informe"),
        h("button", { type: "button", onclick: closeDialog }, "Cerrar"),
        h("button", { class: "primary" }, saved ? "Guardar" : "Añadir al informe"))));
}

// ── Findings ────────────────────────────────────────────────────────────────

function renderFindings() {
  return [h("section", { class: "panel" }, h("div", { class: "row" }, h("h2", { class: "grow" }, "Hallazgos"),
    h("button", { class: "primary", type: "button", onclick: () => editFinding(null) }, "Nuevo hallazgo")),
  project.findings.length ? project.findings.map((f) => h("div", { class: "item" }, badge(f.severity),
    h("div", { class: "grow" }, h("h3", {}, f.title), h("span", { class: "muted small" },
      [f.cvss_score === null ? null : "CVSS " + f.cvss_score.toFixed(1), STATE[f.status], `${f.evidence.length} evidencias`].filter(Boolean).join(" · "))),
    h("button", { type: "button", onclick: () => editFinding(f) }, "Editar")))
    : h("p", { class: "muted" }, "Registra aquí cada vulnerabilidad y enlaza las ejecuciones que la demuestran."))];
}

function editFinding(existing) {
  const f = existing || { title: "", severity: "medium", status: "open", cvss_vector: "", affected: "", description: "", impact: "", remediation: "", references: "", evidence: [] };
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
    const task = project.tasks.find((t) => t.id === e.task_id);
    return [box, `E-${String(i + 1).padStart(2, "0")} · ${e.title || (task ? task.tool : e.task_id)}`];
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
    : h("p", { class: "muted small" }, "Añade ejecuciones al informe desde Pruebas para poder enlazarlas."),
  h("div", { class: "row end" }, existing && h("button", { type: "button", onclick: act(async () => {
    if (!confirm("¿Eliminar este hallazgo? No se puede deshacer.")) return;
    await post("finding-delete", { id: f.id }); closeDialog(); render(); }) }, "Eliminar"),
  h("button", { type: "button", onclick: closeDialog }, "Cancelar"), h("button", { class: "primary" }, "Guardar"))));
}

// ── Report ──────────────────────────────────────────────────────────────────

function renderReport() {
  const move = (index, step) => act(async () => {
    const items = [...project.evidence];
    items.splice(index + step, 0, ...items.splice(index, 1));
    await post("evidence", { items }); render();
  });
  const d = project.details;
  const area = (key) => h("textarea", { class: "tall", value: d[key] });
  const texts = { executive_summary: area("executive_summary"), methodology: area("methodology"), limitations: area("limitations"), conclusion: area("conclusion") };
  const url = `/api/projects/${project.id}/report`;
  return [
    h("section", { class: "panel" }, h("div", { class: "row" }, h("h2", { class: "grow" }, "Informe"),
      h("a", { class: "button", href: url + "?download=1", onclick: warnUnsaved }, "Descargar HTML"),
      h("a", { class: "button", href: url, target: "_blank", rel: "noopener", onclick: warnUnsaved }, "Abrir informe")),
    h("p", { class: "muted" }, "Para el PDF: abre el informe e imprime con “Guardar como PDF”, tamaño A4."),
    project.pending.length ? [h("h3", {}, "Antes de entregarlo"), h("ul", {}, project.pending.map((p) => h("li", {}, p)))]
      : h("p", { class: "good" }, "No falta ningún dato.")),
    h("section", { class: "panel" }, h("h2", {}, "Evidencias incluidas"), project.evidence.length ? project.evidence.map((e, i) => {
      const task = project.tasks.find((t) => t.id === e.task_id);
      return h("div", { class: "item" }, h("span", { class: "badge" }, `E-${String(i + 1).padStart(2, "0")}`),
        h("div", { class: "grow" }, h("h3", {}, e.title || (task ? task.tool : e.task_id)), h("code", {}, task ? task.command : "Tarea no disponible"),
          h("span", { class: "muted small" }, `Líneas ${e.first} a ${e.last}`)),
        h("button", { type: "button", "aria-label": "Subir", disabled: i === 0, onclick: move(i, -1) }, "↑"),
        h("button", { type: "button", "aria-label": "Bajar", disabled: i === project.evidence.length - 1, onclick: move(i, 1) }, "↓"),
        h("button", { type: "button", onclick: act(() => openOutput(e.task_id)) }, "Editar"));
    }) : h("p", { class: "muted" }, "Elige ejecuciones en Pruebas con “Ver / añadir”.")),
    h("section", { class: "panel" }, h("h2", {}, "Textos"), form(async () => {
      await post("details", Object.fromEntries(Object.entries(texts).map(([k, v]) => [k, v.value]))); render(); toast("Textos guardados");
    }, field("Resumen ejecutivo (para dirección, sin tecnicismos)", texts.executive_summary), field("Metodología", texts.methodology),
    field("Limitaciones", texts.limitations), field("Conclusiones", texts.conclusion),
    h("p", { class: "muted small" }, "Separa párrafos con una línea en blanco. Las líneas que empiezan por “- ” forman una lista."),
    h("button", { class: "primary" }, "Guardar textos")))];
}

function warnUnsaved(event) {
  if (dirty) { event.preventDefault(); toast("Guarda los textos antes de generar el informe."); }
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
  const targets = area(s.targets, "203.0.113.10\n203.0.113.0/28"), domains = area(s.domains, "cliente.example\n*.cliente.example");
  const bssids = area(s.bssids, "02:00:00:00:00:01"), vpn = h("input", { value: s.vpn_interface, placeholder: "tun0" });
  const local = s.expires_at && new Date(s.expires_at);
  const day = local ? [local.getFullYear(), local.getMonth() + 1, local.getDate()].map((n) => String(n).padStart(2, "0")).join("-") : "";
  const expires = h("input", { type: "date", required: true, value: day });
  return [
    h("section", { class: "panel" }, h("h2", {}, "Alcance autorizado"),
      h("p", { class: s.problem ? "bad" : "good" }, s.problem || "Vigente. Se comprueba en cada ejecución."),
      form(async () => {
        await post("scope", { targets: lines(targets.value), domains: lines(domains.value), bssids: lines(bssids.value),
          vpn_interface: vpn.value.trim(), expires_at: new Date(expires.value + "T23:59:59").toISOString() });
        delete targets[project.id];
        render(); toast("Alcance guardado");
      }, h("p", { class: "muted small" }, "Incluye solo lo que el cliente autorizó por escrito. “cliente.example” cubre ese nombre; “*.cliente.example”, sus subdominios."),
      h("div", { class: "grid" }, field("IP y redes (una por línea)", targets), field("Dominios (uno por línea)", domains), field("BSSID Wi-Fi (opcional)", bssids)),
      h("div", { class: "grid" }, field("Autorizado hasta (incluido)", expires), field("Interfaz VPN (opcional)", vpn)),
      h("button", { class: "primary" }, "Guardar alcance"))),
    h("section", { class: "panel" }, h("h2", {}, "Datos del informe"), form(async () => {
      await post("details", Object.fromEntries(Object.entries(parts).map(([k, v]) => [k, v.value])));
      state = await api("state"); renderSide(); render(); toast("Datos guardados");
    }, h("div", { class: "grid" }, Object.entries(parts).map(([k, v]) => field(labels[k], v))), h("button", { class: "primary" }, "Guardar datos")))];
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
    else route().catch((error) => toast(error.message));
  });
  window.addEventListener("beforeunload", (event) => { if (dirty) event.preventDefault(); });
  await route();
}

start().catch((error) => fill($("main"), h("div", { class: "panel notice" }, h("h2", {}, "No se pudo abrir el panel"),
  h("p", {}, error.status === 401 ? "Abre la dirección completa que aparece en la terminal al iniciar el panel." : error.message))));
