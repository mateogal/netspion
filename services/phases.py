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
        Step("passive_info", "whois", "Titular y fechas del dominio (whois)"),
        Step("passive_info", "theharvester", "Correos, nombres y equipos (theHarvester)"),
        Step("web", "find_subdomains_sf", "Subdominios (Subfinder)"),
        Step("osint", "assetfinder", "Subdominios (Assetfinder)"),
        Step("osint", "sublist3r", "Subdominios (Sublist3r)"),
        Step("osint", "findomain", "Subdominios (Findomain)"),
        Step("osint", "amass", "Subdominios (Amass)", note="Puede tardar mucho. Al terminar, usa «Resultados de Amass»."),
        Step("osint", "amass_names", "Resultados de Amass", auto=False, note="Lánzalo cuando Amass haya terminado."),
        Step("osint", "gau", "URL históricas (gau)"),
        Step("osint", "waybackurls", "URL en Wayback Machine (waybackurls)", auto=False,
             note="Kali no lo empaqueta; gau ya consulta la misma fuente."),
    )),
    Phase("scan", "2. Escaneo y descubrimiento", "Qué equipos, nombres y puertos responden.", (
        Step("active_info", "nslookup_dig", "Registros DNS (nslookup y dig)"),
        Step("osint", "dns_recon", "Registros DNS y servidores (dnsrecon)"),
        Step("osint", "dns_enum", "Subdominios por diccionario (dnsenum)"),
        Step("web", "find_subdomains_gb", "Subdominios por diccionario (Gobuster)"),
        Step("active_info", "host_discover", "Equipos activos (Nmap)"),
        Step("active_info", "syn_port_scan", "Puertos TCP (Nmap SYN)"),
        Step("active_info", "tcp_port_scan", "Puertos TCP sin privilegios (Nmap connect)", auto=False,
             note="Alternativa a SYN si Nmap no tiene privilegios."),
        Step("active_info", "udp_port_scan", "Puertos UDP (Nmap)", auto=False, note="Lento: empieza por los 100 más comunes.",
             values={"ports": "top-100"}),
        Step("web", "httpx", "Servicios web activos (httpx)", values={"tech_detect": "Yes"},
             requires=("url",)),
    )),
    Phase("enum", "3. Enumeración", "Versiones, tecnologías, rutas y recursos de cada servicio.", (
        Step("active_info", "service_scan", "Versiones de servicios (Nmap)"),
        Step("active_info", "os_detection", "Sistema operativo (Nmap)"),
        Step("active_info", "nse_http", "Detalles HTTP (scripts de Nmap)"),
        Step("active_info", "nse_smb", "Recursos y usuarios SMB (scripts de Nmap)", values={"ports": "139,445"}),
        Step("osint", "enum4linux", "Enumeración SMB por nombre (enum4linux)", auto=False,
             note="Solo si hay un servidor Windows o Samba."),
        Step("web", "whatweb", "Tecnologías web (WhatWeb)"),
        Step("web", "nuclei_tech", "Tecnologías web (Nuclei)"),
        Step("web", "waf_detector", "Cortafuegos de aplicación (wafw00f)"),
        Step("evasion", "lb_detector", "Balanceador de carga (lbd)"),
        Step("web", "katana", "Mapa de enlaces (Katana)"),
        Step("web", "jsanalyze", "Rutas dentro de JavaScript (Katana)"),
        Step("web", "find_url_directories", "Carpetas y archivos (Gobuster)"),
        Step("web", "fuzzing_url_params", "Rutas por diccionario (ffuf)", auto=False,
             note="Escribe FUZZ en la URL donde quieras probar; si no, prueba rutas."),
        Step("web", "fuzzing_req_file", "Diccionario sobre una petición guardada (ffuf)", auto=False,
             note="Necesita un archivo con la petición y la palabra FUZZ."),
        Step("active_info", "aggressive_scan", "Escaneo completo (Nmap -A)", auto=False, note="Muy visible para el cliente."),
    )),
    Phase("vuln", "4. Análisis de vulnerabilidades", "Qué fallos conocidos o de configuración podrían existir.", (
        Step("active_info", "vuln_scan", "Vulnerabilidades conocidas (scripts de Nmap)"),
        Step("web", "nuclei", "Vulnerabilidades web (Nuclei)"),
        Step("web", "wpscan", "WordPress (WPScan)", auto=False, note="Solo si el sitio usa WordPress."),
        Step("active_info", "nse_all", "Todos los scripts seguros (Nmap)", auto=False, note="Lento."),
        Step("web", "gitleaks", "Secretos en un repositorio (Gitleaks)", auto=False,
             note="Necesita una copia local del repositorio del cliente."),
    )),
    Phase("exploit", "5. Explotación", "Demostrar el impacto de un fallo confirmado, solo con autorización expresa.", (
        Step("web", "commix", "Inyección de comandos (Commix)", auto=False,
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
