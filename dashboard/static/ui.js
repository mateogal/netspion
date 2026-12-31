// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"use strict";
// Building blocks shared by the page. Everything is made with DOM nodes and
// textContent: tool output is untrusted.

const $ = (id) => document.getElementById(id);

function h(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (key === "class") node.className = value;
    else if (key === "value") node.value = value;
    else node.setAttribute(key, value === true ? "" : value);
  }
  node.replaceChildren(...flat(children));
  if (tag === "select" && props && props.value !== undefined) node.value = props.value;
  return node;
}

const flat = (children) => children.flat(4).filter((c) => c !== null && c !== undefined && c !== false);

// Replaces the content and keeps the keyboard on the same control (data-key).
function fill(node, ...children) {
  const key = node.contains(document.activeElement) && document.activeElement.dataset.key;
  node.replaceChildren(...flat(children));
  if (key) [...node.querySelectorAll("[data-key]")].find((n) => n.dataset.key === key)?.focus({ preventScroll: true });
}

// ── Icons ───────────────────────────────────────────────────────────────────

const ICONS = {
  home: "M3 11l9-8 9 8v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z",
  folder: "M3 6a1 1 0 0 1 1-1h5l2 3h9a1 1 0 0 1 1 1v9a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z",
  archive: "M3 4h18v5H3zM5 9v10a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9M10 13h4",
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM16 16l5 5",
  plus: "M12 5v14M5 12h14",
  more: "M12 5v.01M12 12v.01M12 19v.01",
  chevron: "M9 6l6 6-6 6",
  check: "M5 12.5l4.5 4.5L19 7.5",
  cross: "M6 6l12 12M18 6L6 18",
  stop: "M7 7h10v10H7z",
  clock: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2",
  alert: "M12 3.5L2.5 20h19zM12 10v4.5M12 17.5v.01",
  play: "M8 5l11 7-11 7z",
  tune: "M4 7h9M17 7h3M4 17h3M11 17h9M15 4.5v5M9 14.5v5",
  file: "M6 3h8l4 4v14H6zM14 3v4h4",
  menu: "M4 6h16M4 12h16M4 18h16",
  shield: "M12 3l7.5 3v5.5c0 4.7-3 8-7.5 9.5-4.5-1.5-7.5-4.8-7.5-9.5V6zM12 8.5v4M12 15.5v.01",
  save: "M12 4v11M7 10.5l5 5 5-5M5 20h14",
  restore: "M12 15.5v-11M7 9l5-5 5 5M5 20h14",
};

function icon(name, label) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg"), path = document.createElementNS(svg.namespaceURI, "path");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "icon i-" + name);
  if (label) { svg.setAttribute("role", "img"); svg.setAttribute("aria-label", label); } else svg.setAttribute("aria-hidden", "true");
  path.setAttribute("d", ICONS[name]);
  svg.append(path);
  return svg;
}

const spinner = (label) => h("span", { class: "spinner", role: label ? "img" : null, "aria-label": label, "aria-hidden": label ? null : "true" });

// Without a percentage the bar only says that something is moving.
function bar(percent, label) {
  const known = percent !== null && percent !== undefined;
  return h("progress", { class: "bar", max: 100, "aria-label": label, value: known ? percent : undefined });
}

const skeleton = () => h("div", { class: "skeleton", role: "status", "aria-label": "Cargando" }, h("i"), h("i"), h("i"), h("i"));

const empty = (name, title, text, ...actions) => h("div", { class: "empty" }, icon(name), h("h3", {}, title), text && h("p", {}, text), actions);

// ── Messages and requests ───────────────────────────────────────────────────

function toast(message) {
  $("toast").textContent = message;
  $("toast").classList.add("show");
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => $("toast").classList.remove("show"), Math.min(12000, 3000 + message.length * 40));
}

async function api(path, body) {
  const file = body instanceof Blob, options = body === undefined ? {} : { method: "POST",
    headers: { "Content-Type": file ? "application/zip" : "application/json", "X-Netspion": "1" }, body: file ? body : JSON.stringify(body) };
  let response;
  try { response = await fetch("/api/" + path, options); } catch { throw new Error("El panel no responde. ¿Sigue abierto en la terminal?"); }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw Object.assign(new Error(data.error || "Error " + response.status), { status: response.status });
  return data;
}

// Shows the thin bar at the top while something loads or is saved.
async function busy(work) {
  busy.count = (busy.count || 0) + 1;
  document.body.classList.add("busy");
  try { return await work(); } finally { if (!--busy.count) document.body.classList.remove("busy"); }
}

// Runs an action from a button: blocks double clicks and shows progress and errors.
const act = (work) => async (event) => {
  event.preventDefault();
  const button = event.submitter || event.currentTarget;
  $("toast").classList.remove("show"); // what it says is about something earlier
  button.disabled = true;
  button.classList.add("working");
  try { await busy(work); } catch (error) { toast(error.message); } finally { button.disabled = false; button.classList.remove("working"); }
};

// ── Controls ────────────────────────────────────────────────────────────────

const field = (label, control) => h("label", {}, h("span", {}, label), control);
const options = (map) => Object.entries(map).map(([value, label]) => h("option", { value }, label));
const iconButton = (name, label, onclick, props) => h("button", { type: "button", class: "icon-only", title: label, "aria-label": label, onclick, ...props }, icon(name));

function searchBox(placeholder, value, oninput, props) {
  const input = h("input", { type: "search", placeholder, value, "aria-label": placeholder, autocomplete: "off", spellcheck: "false",
    oninput: () => oninput(input.value), ...props });
  return h("div", { class: "search" }, icon("search"), input);
}

// Exclusive filters: {key: [label, count]}. A filter without results stays visible but dimmed.
const chips = (name, items, current, onpick) => h("div", { class: "chips", role: "group", "aria-label": name },
  Object.entries(items).map(([key, [label, count]]) => h("button", { type: "button", "data-key": `${name}-${key}`, "aria-pressed": String(key === current),
    class: count === 0 ? "none" : null, onclick: () => onpick(key) }, label, count !== undefined && h("span", { class: "count" }, String(count)))));

// Folder that remembers whether it was open while the page lives.
const folds = new Map();
function fold(key, open, summary, body, props) {
  const node = h("details", { ...props, class: "fold " + (props?.class || ""), open: folds.get(key) ?? open,
    // Browsers also send "toggle" for the initial state; only a real change is remembered.
    ontoggle: () => { if (node.open !== (folds.get(key) ?? open)) folds.set(key, node.open); } },
  h("summary", { "data-key": "fold-" + key }, icon("chevron"), summary), h("div", { class: "fold-body" }, body));
  return node;
}

// Button that opens a small menu: [label, action, danger?].
function menu(label, items, trigger) {
  const button = trigger || iconButton("more", label);
  button.setAttribute("aria-haspopup", "menu");
  button.addEventListener("click", (event) => {
    event.preventDefault();
    event.stopPropagation();
    const was = menu.open?.button === button;
    closeMenu();
    if (was) return;
    const list = h("div", { class: "menu", role: "menu", "aria-label": label }, items().filter(Boolean).map(([text, run, danger]) => h("button", {
      type: "button", role: "menuitem", class: danger ? "bad" : null, onclick: (e) => { e.stopPropagation(); closeMenu(); run(e); } }, text)));
    document.body.append(list);
    const at = button.getBoundingClientRect(), size = list.getBoundingClientRect();
    list.style.left = Math.max(8, Math.min(at.right - size.width, innerWidth - size.width - 8)) + "px";
    list.style.top = (at.bottom + size.height + 8 > innerHeight ? Math.max(8, at.top - size.height - 4) : at.bottom + 4) + "px";
    button.setAttribute("aria-expanded", "true");
    menu.open = { button, list };
    list.querySelector("button")?.focus();
  });
  return button;
}
function closeMenu(refocus) {
  if (!menu.open) return;
  const { button, list } = menu.open;
  menu.open = null;
  list.remove();
  button.removeAttribute("aria-expanded");
  if (refocus) button.focus();
}
document.addEventListener("click", () => closeMenu());
addEventListener("resize", () => closeMenu());
addEventListener("scroll", () => closeMenu(), true);
document.addEventListener("keydown", (event) => {
  if (!menu.open) return;
  const items = [...menu.open.list.querySelectorAll("button")], at = items.indexOf(document.activeElement);
  if (event.key === "Escape" || event.key === "Tab") closeMenu(true);
  else if (event.key === "ArrowDown") items[(at + 1) % items.length].focus();
  else if (event.key === "ArrowUp") items[(at - 1 + items.length) % items.length].focus();
  else return;
  event.preventDefault();
});

function openDialog(...children) {
  openDialog.typed = false;
  $("dialog").className = "";
  $("dialog").replaceChildren(...flat(children));
  if (!$("dialog").open) $("dialog").showModal();
}
const closeDialog = () => { openDialog.typed = false; $("dialog").close(); };

// ── Unsaved text ────────────────────────────────────────────────────────────

const discarding = () => confirm("Hay cambios sin guardar. ¿Descartarlos?");

// Cancel, Escape and the back gesture of a phone. Controls marked data-ask="no" hold nothing worth asking for.
const dismissDialog = () => { if (!openDialog.typed || discarding()) closeDialog(); };
$("dialog").addEventListener("input", (event) => { if (event.target.dataset.ask !== "no") openDialog.typed = true; });
$("dialog").addEventListener("keydown", (event) => { if (event.key === "Escape" && !event.isComposing) { event.preventDefault(); dismissDialog(); } });
$("dialog").addEventListener("cancel", (event) => { event.preventDefault(); dismissDialog(); });

// In the forms of the page, defaultValue is the saved value: the browser itself can go back to it.
const keptForms = () => [...document.querySelectorAll("form[data-kept]")];
const controls = (form) => [...form.querySelectorAll("input,textarea")];
const isEdited = (control) => control.value !== control.defaultValue;
const unsaved = () => Boolean(openDialog.typed) || keptForms().some((form) => controls(form).some(isEdited));

// Asks before going somewhere else, and discards the text if the answer is yes.
function leave() {
  if (!unsaved()) return true;
  if (!discarding()) return false;
  openDialog.typed = false;
  for (const form of keptForms()) form.reset();
  return true;
}

// ── Text ────────────────────────────────────────────────────────────────────

const lines = (text) => text.split("\n").map((s) => s.trim()).filter(Boolean);
const plain = (text) => text.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/\s+/g, " ").trim();
const matches = (query, ...texts) => { const all = plain(texts.join(" ")); return plain(query).split(" ").every((word) => all.includes(word)); };
const sizeOf = (bytes) => { const [unit, size] = bytes < 1e6 ? ["KB", 1e3] : bytes < 1e9 ? ["MB", 1e6] : ["GB", 1e9];
  return `${(bytes / size).toLocaleString("es", { maximumFractionDigits: bytes < 1e6 ? 0 : 1 })} ${unit}`; };
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;
const when = (iso) => new Date(iso).toLocaleString("es", { dateStyle: "short", timeStyle: "medium" });
const dayOf = (iso) => new Date(iso).toLocaleDateString("es", { day: "numeric", month: "short", year: "numeric" });

function ago(iso) {
  const seconds = (Date.now() - new Date(iso)) / 1000, format = new Intl.RelativeTimeFormat("es", { numeric: "auto" });
  if (seconds < 60) return "hace un momento";
  for (const [unit, size, next] of [["minute", 60, 3600], ["hour", 3600, 86400], ["day", 86400, 2592000]]) {
    if (seconds < next) return format.format(-Math.floor(seconds / size), unit);
  }
  return dayOf(iso);
}

function lasted(from, to) {
  const s = Math.max(0, Math.round((new Date(to || Date.now()) - new Date(from)) / 1000)), two = (n) => String(n).padStart(2, "0");
  return s < 60 ? `${s} s` : s < 3600 ? `${Math.floor(s / 60)}:${two(s % 60)} min` : `${Math.floor(s / 3600)}:${two(Math.floor(s / 60) % 60)} h`;
}
// Clocks of running tasks advance on their own, without asking the server.
const clock = (iso) => h("span", { class: "clock", "data-since": iso }, lasted(iso));
setInterval(() => { for (const node of document.querySelectorAll("[data-since]")) node.textContent = lasted(node.dataset.since); }, 1000);
