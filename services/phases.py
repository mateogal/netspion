# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Phases of a penetration test, as a guided order over the service actions.

Data only: a phase lists actions that already exist in ``REGISTRY``, so nothing
here builds a command. ``auto`` steps run when the operator launches the whole
phase; the others need a decision or an input first and are launched one by one.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Step:
    module: str
    action: str
    title: str
    auto: bool = True
    note: str = ""
    values: dict = field(default_factory=dict)  # win over the profile
    requires: tuple[str, ...] = ()  # optional for the action, needed for one click
    group: str = ""  # heading that gathers similar steps in the panel


@dataclass(frozen=True)
class Phase:
    name: str
    title: str
    goal: str
    steps: tuple[Step, ...] = ()
    cli: str = ""  # what to do from the CLI, when the panel does not cover it


@dataclass(frozen=True)
class Profile:
    name: str
    title: str
    summary: str
    values: dict


PHASES = (
    Phase("recon", "1. Reconocimiento", "Qué se sabe del cliente en fuentes públicas, sin escanear sus equipos.", (
        Step("passive_info", "whois", "Titular y fechas del dominio (whois)", group="Dominio y personas"),
        Step("passive_info", "theharvester", "Correos, nombres y equipos (theHarvester)", group="Dominio y personas"),
        Step("web", "find_subdomains_sf", "Subdominios (Subfinder)", group="Subdominios"),
        Step("osint", "assetfinder", "Subdominios (Assetfinder)", group="Subdominios"),
        Step("osint", "sublist3r", "Subdominios (Sublist3r)", group="Subdominios"),
        Step("osint", "findomain", "Subdominios (Findomain)", group="Subdominios"),
        Step("osint", "amass", "Subdominios (Amass)", group="Subdominios", note="Puede tardar mucho. Al terminar, usa «Resultados de Amass»."),
        Step("osint", "amass_names", "Resultados de Amass", group="Subdominios", auto=False, note="Lánzalo cuando Amass haya terminado."),
        Step("osint", "gau", "URL históricas (gau)", group="URL históricas"),
        Step("osint", "waybackurls", "URL en Wayback Machine (waybackurls)", group="URL históricas", auto=False,
             note="Kali no lo empaqueta; gau ya consulta la misma fuente."),
    )),
    Phase("scan", "2. Escaneo y descubrimiento", "Qué equipos, nombres y puertos responden.", (
        Step("active_info", "nslookup_dig", "Registros DNS (nslookup y dig)", group="DNS"),
        Step("osint", "dns_recon", "Registros DNS y servidores (dnsrecon)", group="DNS"),
        Step("osint", "dns_enum", "Subdominios por diccionario (dnsenum)", group="Subdominios por diccionario"),
        Step("web", "find_subdomains_gb", "Subdominios por diccionario (Gobuster)", group="Subdominios por diccionario"),
        Step("active_info", "host_discover", "Equipos activos (Nmap)", group="Equipos y puertos"),
        Step("active_info", "syn_port_scan", "Puertos TCP (Nmap SYN)", group="Equipos y puertos"),
        Step("active_info", "tcp_port_scan", "Puertos TCP sin privilegios (Nmap connect)", group="Equipos y puertos", auto=False,
             note="Alternativa a SYN si Nmap no tiene privilegios."),
        Step("active_info", "udp_port_scan", "Puertos UDP (Nmap)", group="Equipos y puertos", auto=False, note="Lento: empieza por los 100 más comunes.",
             values={"ports": "top-100"}),
        Step("web", "httpx", "Servicios web activos (httpx)", group="Servicios web", values={"tech_detect": "Yes"},
             requires=("url",)),
    )),
    Phase("enum", "3. Enumeración", "Versiones, tecnologías, rutas y recursos de cada servicio.", (
        Step("active_info", "service_scan", "Versiones de servicios (Nmap)", group="Servicios de red"),
        Step("active_info", "os_detection", "Sistema operativo (Nmap)", group="Servicios de red"),
        Step("active_info", "nse_http", "Detalles HTTP (scripts de Nmap)", group="Tecnologías del sitio"),
        Step("active_info", "nse_smb", "Recursos y usuarios SMB (scripts de Nmap)", group="Servicios de red", values={"ports": "139,445"}),
        Step("osint", "enum4linux", "Enumeración SMB por nombre (enum4linux)", group="Servicios de red", auto=False,
             note="Solo si hay un servidor Windows o Samba."),
        Step("web", "whatweb", "Tecnologías web (WhatWeb)", group="Tecnologías del sitio"),
        Step("web", "nuclei_tech", "Tecnologías web (Nuclei)", group="Tecnologías del sitio"),
        Step("web", "waf_detector", "Cortafuegos de aplicación (wafw00f)", group="Tecnologías del sitio"),
        Step("evasion", "lb_detector", "Balanceador de carga (lbd)", group="Tecnologías del sitio"),
        Step("web", "katana", "Mapa de enlaces (Katana)", group="Rutas y contenido"),
        Step("web", "jsanalyze", "Rutas dentro de JavaScript (Katana)", group="Rutas y contenido"),
        Step("web", "find_url_directories", "Carpetas y archivos (Gobuster)", group="Rutas y contenido"),
        Step("web", "fuzzing_url_params", "Rutas por diccionario (ffuf)", group="Rutas y contenido", auto=False,
             note="Escribe FUZZ en la URL donde quieras probar; si no, prueba rutas."),
        Step("web", "fuzzing_req_file", "Diccionario sobre una petición guardada (ffuf)", group="Rutas y contenido", auto=False,
             note="Necesita un archivo con la petición y la palabra FUZZ."),
        Step("active_info", "aggressive_scan", "Escaneo completo (Nmap -A)", group="Servicios de red", auto=False, note="Muy visible para el cliente."),
    )),
    Phase("vuln", "4. Análisis de vulnerabilidades", "Qué fallos conocidos o de configuración podrían existir.", (
        Step("active_info", "vuln_scan", "Vulnerabilidades conocidas (scripts de Nmap)", group="Red y servicios"),
        Step("web", "nuclei", "Vulnerabilidades web (Nuclei)", group="Sitio web"),
        Step("web", "nuclei_cve", "CVE concretas (Nuclei)", group="CVE concretas", auto=False,
             note="Elígelas en la pestaña CVE, o escríbelas en los ajustes."),
        Step("active_info", "nse_cve", "Vulnerabilidad concreta (script de Nmap)", group="CVE concretas", auto=False,
             note="Elígela en la pestaña CVE, o escribe el script en los ajustes."),
        Step("web", "wpscan", "WordPress (WPScan)", group="Sitio web", auto=False, note="Solo si el sitio usa WordPress."),
        Step("active_info", "nse_all", "Todos los scripts seguros (Nmap)", group="Red y servicios", auto=False, note="Lento."),
        Step("web", "gitleaks", "Secretos en un repositorio (Gitleaks)", group="Código fuente", auto=False,
             note="Necesita una copia local del repositorio del cliente."),
    )),
    Phase("exploit", "5. Explotación", "Demostrar el impacto de un fallo confirmado, solo con autorización expresa.", (
        Step("web", "commix", "Inyección de comandos (Commix)", group="Inyección", auto=False,
             note="Lánzalo solo contra un parámetro que ya hayas identificado."),
    ), cli="El resto se lanza desde la CLI con este proyecto activo; aquí verás las tareas y sus resultados."),
    Phase("post", "6. Post-explotación", "Qué permitiría el acceso conseguido y qué hay que limpiar al terminar.",
          cli="Se trabaja desde la CLI con este proyecto activo; aquí verás las tareas y sus resultados."),
    Phase("report", "7. Informe", "Convertir los resultados en hallazgos y entregarlos."),
)

# Offered by the CLI but not in a phase, because something above already does it.
NOT_IN_PHASES = {("osint", "full_recon"), ("osint", "httpx"), ("evasion", "waf_detector"), ("active_info", "gitleaks")}

# An empty value removes the option and leaves the tool's own default.
PROFILES = (
    Profile("stealth", "Sigiloso", "Lento y con poco ruido, para entornos frágiles o vigilados.", {
        "speed": "2", "rate": "", "max_retries": "1", "threads": "2", "req_rate": "5", "depth": "2",
        "severity": "high,critical", "detection": "passive", "aggression": "1", "callbacks": "No"}),
    Profile("balanced", "Equilibrado", "Buen punto de partida para la mayoría de los clientes.", {
        "speed": "3", "rate": "300", "threads": "10", "req_rate": "50", "depth": "3",
        "severity": "low,medium,high,critical", "detection": "mixed", "aggression": "1", "js_crawl": "Yes"}),
    Profile("deep", "Exhaustivo", "Todos los puertos y más peticiones: acuerda antes el horario con el cliente.", {
        "speed": "4", "rate": "1000", "ports": "all", "threads": "40", "req_rate": "150", "depth": "5",
        "severity": "info,low,medium,high,critical", "detection": "aggressive", "aggression": "3", "js_crawl": "Yes",
        "all_sources": "Yes", "extensions": "php,html,txt,bak,zip"}),
)
