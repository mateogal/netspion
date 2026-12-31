// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"use strict";
// Uses the real panel as a person would. test_interface.py adds it to the page
// and reads the problems it leaves in the document.

(async () => {
  const problems = [], asked = [];
  let answer = false, step = "abrir el panel";
  window.confirm = (question) => { asked.push(question); return answer; };

  const equal = (what, actual, expected) => {
    if (JSON.stringify(actual) !== JSON.stringify(expected)) problems.push(`${what}: ${JSON.stringify(actual)} en vez de ${JSON.stringify(expected)}`);
  };
  const until = async (what, test) => {
    step = what;
    for (let i = 0; i < 400; i++) { if (test()) return; await new Promise((resolve) => setTimeout(resolve, 25)); }
    throw new Error("no llegó a ocurrir");
  };
  const control = (label) => [...document.querySelectorAll("label")].find((node) => node.textContent.startsWith(label)).querySelector("input,textarea,select");
  const type = (node, value) => { node.value = value; node.dispatchEvent(new Event("input", { bubbles: true })); };
  const click = (text) => [...document.querySelectorAll("button")].find((node) => node.textContent === text && !node.disabled).click();
  const open = async (key) => { location.hash = `#/${id}/${key}`; await until("abrir " + key, () => project && tab === key && route.shown === location.hash); };
  const escape = () => $("dialog").dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
  const aim = () => ["Dominio", "URL", "IP o red"].map((label) => control(label).value);
  const scope = (domain) => ({ targets: ["192.0.2.0/28"], domains: [domain], bssids: [], vpn_interface: "", expires_at: "2999-01-01T00:00:00Z" });
  let id = "";

  try {
    await until("abrir el panel", () => state && catalog && past.data && $("home-history").textContent);
    id = state.projects[0].id;

    // The target follows the scope, even if the tests were opened before defining it.
    await open("tests");
    equal("objetivo sin alcance", aim(), ["", "", ""]);
    await open("setup");
    type(control("Auditor"), "Ana");
    type(control("IP y redes"), "192.0.2.0/28");
    type(control("Dominios"), "lab.htb");
    type(control("Autorizado hasta"), "2999-01-01");
    click("Guardar alcance");
    await until("guardar el alcance", () => !project.scope.problem && $("toast").textContent === "Alcance guardado");

    // Saving one form leaves alone what is half written in another.
    equal("auditor sin guardar tras guardar el alcance", [control("Auditor").value, project.details.tester, unsaved()], ["Ana", "", true]);
    click("Guardar datos");
    await until("guardar los datos", () => project.details.tester === "Ana" && !unsaved());
    await open("tests");
    equal("objetivo tras definir el alcance", aim(), ["lab.htb", "https://lab.htb/", "192.0.2.0/28"]);
    equal("preguntas hasta aquí", asked, []);

    // What was typed by hand stays when another window changes the scope.
    type(control("URL"), "https://lab.htb/app");
    await api(`projects/${id}/scope`, scope("otro.htb"));
    await pulse();
    equal("objetivo tras cambiar el alcance en otra ventana", aim(), ["otro.htb", "https://lab.htb/app", "192.0.2.0/28"]);

    // The home page tells what was done, opens it, and a published vulnerability is tested from there.
    const start = async () => { location.hash = "#/home"; await until("ir al inicio", () => !project && page === "home" && past.data.tasks.length === 3 && document.querySelector(".columns")); };
    const text = (selector) => document.querySelector(selector).textContent;
    await start();
    equal("tarjetas del inicio", ["Proyectos activos", "Pruebas en marcha", "Alcances por revisar"].map((name) => text(`[data-key="tile-${name}"] strong`)), ["1", "0", "0"]);
    equal("pruebas del periodo", text(".facts strong"), "3");
    document.querySelector(".columns").dispatchEvent(new KeyboardEvent("keydown", { key: "ArrowLeft", bubbles: true, cancelable: true }));
    equal("detalle con el teclado", [$("tip").hidden, $("tip").textContent.includes("prueba")], [false, true]);
    equal("autoría", [text("#legal").includes("creado por Mateo Galagorri"), text("#legal").includes("AGPLv3")], [true, true]);
    document.querySelector("[data-key^=event-task]").click();
    await until("abrir una prueba del historial", () => project && $("dialog").open && $("dialog").querySelector(".output"));
    equal("prueba del historial", [tab, $("tip").hidden], ["results", true]);
    escape();
    await start();
    document.querySelector("[data-key='kev-CVE-2024-0001']").click();
    click("Probar contra un cliente…");
    equal("clientes con alcance", [...$("dialog").querySelectorAll("option")].map((o) => o.value), [id]);
    click("Continuar");
    await until("preparar la prueba", () => project && tab === "cves" && $("dialog").open && $("dialog").textContent.includes("Nuclei contra la URL"));
    equal("vulnerabilidad elegida", [[...cve.picked.keys()], control("URL").value, project.tasks.length], [["CVE-2024-0001"], "https://lab.htb/app", 3]);
    escape();
    await until("la lista de vulnerabilidades", () => document.querySelectorAll("#cves .cve-dates").length === 2);
    equal("de la más nueva a la más vieja", [...document.querySelectorAll("#cves .cve-dates")].map((n) => n.textContent),
      ["Publicada 2 ene 2024 · Añadida por CISA 1 feb 2024", "Publicada 6 may 2023 · Añadida por CISA 1 mar 2024"]);

    // A window with something typed in it asks before closing; one without closes at once.
    await open("findings");
    click("Nuevo hallazgo");
    type(control("Título"), "Inyección SQL");
    escape();
    $("dialog").dispatchEvent(new Event("cancel", { cancelable: true }));
    click("Cancelar");
    equal("hallazgo a medias tras decir que no", [asked.length, $("dialog").open, control("Título").value], [3, true, "Inyección SQL"]);
    answer = true;
    escape();
    equal("hallazgo a medias tras decir que sí", [asked.length, $("dialog").open], [4, false]);
    click("Nuevo hallazgo");
    escape();
    equal("ventana sin nada escrito", [asked.length, $("dialog").open], [4, false]);
    await openOutput(project.evidence[0].task_id);
    type(control("Origen"), "stderr");
    escape();
    equal("cambiar de salida no es escribir", [asked.length, $("dialog").open], [4, false]);

    // The texts of the report survive the changes made to its evidence, here or in another window.
    await open("report");
    const summary = () => document.querySelector("[aria-label='Resumen ejecutivo']"), order = () => project.evidence.map((e) => e.title);
    type(summary(), "Texto a medias");
    [...document.querySelectorAll("[aria-label=Bajar]")][0].click();
    await until("mover una evidencia", () => order().join() === "Dos,Uno");
    await openOutput(project.evidence[0].task_id);
    const extra = project.tasks.find((t) => !project.evidence.some((e) => e.task_id === t.id));
    await api(`projects/${id}/evidence`, { task_id: extra.id, title: "Tres" });
    type(control("Título en el informe"), "Dos bis");
    click("Guardar");
    await until("guardar una evidencia", () => !$("dialog").open);
    equal("evidencias de las dos ventanas", order(), ["Dos bis", "Uno", "Tres"]);
    equal("texto a medias", [summary().value, project.details.executive_summary, unsaved()], ["Texto a medias", "", true]);

    // The Back button also asks, and staying keeps the page and its address.
    answer = false;
    const here = location.hash;
    history.back();
    await until("volver atrás", () => asked.length === 5);
    equal("tras quedarse", [location.hash, summary().value], [here, "Texto a medias"]);
    answer = true;
    go("findings");
    await until("salir descartando", () => tab === "findings" && !unsaved());
    await open("report");
    equal("texto descartado", [asked.length, summary().value], [6, ""]);

    // A copy leaves through the browser and comes back as another project.
    const files = [], dialog = $("dialog"), menuOf = (label) => document.querySelector(`#main [aria-label="${label}"]`).click();
    HTMLAnchorElement.prototype.click = function () { files.push({ url: this.href, name: this.download }); };
    const choose = (content, name) => { const data = new DataTransfer(); data.items.add(new File([content], name)); dialog.querySelector("input[type=file]").files = data.files; };
    type(summary(), "Texto a medias");
    saveCopy([ownSummary()], "este proyecto");
    equal("copia con texto a medias", [dialog.open, files.length], [false, 0]);
    go("setup");
    await until("ir a los datos", () => tab === "setup");
    click("Guardar copia…");
    click("Guardar copia");
    await until("guardar la copia", () => files.length && !dialog.open);
    const copied = await (await fetch(files[0].url)).blob(), name = project.details.name;
    equal("descarga", [files.length, files[0].name.startsWith("copia-" + id), $("toast").textContent.includes(files[0].name), copied.size > 1000], [1, true, true, true]);
    location.hash = "#/projects";
    await until("ir a los proyectos", () => $("home-list"));
    menuOf("Copias de seguridad");
    click("Recuperar una copia…");
    choose("esto no es una copia", "otra.zip");
    click("Recuperar");
    await until("rechazar otro archivo", () => dialog.querySelector("[role=alert]").textContent.includes("no es una copia"));
    equal("tras rechazarlo", [dialog.open, dialog.querySelector("[role=status]").hidden, state.projects.length], [true, true, 1]);
    choose(copied, files[0].name);
    click("Recuperar");
    await until("recuperar la copia", () => dialog.textContent.includes("Proyecto recuperado"));
    const back = state.projects.find((p) => p.id !== id);
    equal("proyecto recuperado", [state.projects.length, back.name.startsWith(name + " (copia del "), back.tasks, dialog.querySelector("a").hash],
      [2, true, 3, `#/${back.id}/tests`]);
  } catch (error) { problems.push(`Al ${step}: ${error.message}`); }
  document.body.replaceChildren(h("pre", { id: "problems" }, JSON.stringify(problems)));
})();
