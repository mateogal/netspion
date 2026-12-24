#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
# Instalador de Netspion para Kali Linux (equipo, máquina virtual o WSL).
#
#   bash install.sh            panel y sus herramientas
#   bash install.sh --help     el resto de opciones
#
# Se puede repetir: solo instala lo que falta y nunca toca los resultados.
# Todo está dentro de funciones para que una descarga cortada no ejecute nada.

set -uo pipefail

REPO=${NETSPION_REPO:-https://github.com/mateogal/netspion.git}
DATA=${XDG_DATA_HOME:-$HOME/.local/share}/netspion
CONF=${XDG_CONFIG_HOME:-$HOME/.config}/netspion/env
BIN=$HOME/.local/bin/netspion
DESKTOP=${XDG_DATA_HOME:-$HOME/.local/share}/applications/netspion.desktop
VENV=$DATA/venv
AMASS_DATA=/var/lib/libpostal

# comando:paquete de Kali. waybackurls no tiene paquete; gau consulta la misma fuente.
BASE_TOOLS="git:git curl:curl python3:python3"
PANEL_TOOLS="nmap:nmap dig:bind9-dnsutils nslookup:bind9-dnsutils whois:whois theHarvester:theharvester
  dnsenum:dnsenum dnsrecon:dnsrecon enum4linux:enum4linux amass:amass assetfinder:assetfinder sublist3r:sublist3r
  findomain:findomain subfinder:subfinder getallurls:getallurls gobuster:gobuster ffuf:ffuf nuclei:nuclei
  httpx-toolkit:httpx-toolkit katana:katana wpscan:wpscan whatweb:whatweb wafw00f:wafw00f lbd:lbd
  commix:commix gitleaks:gitleaks"
CLI_TOOLS="sqlmap:sqlmap msfconsole:metasploit-framework searchsploit:exploitdb
  impacket-secretsdump:impacket-scripts responder:responder crackmapexec:crackmapexec netexec:netexec
  bloodhound-python:bloodhound.py certipy-ad:certipy-ad enum4linux-ng:enum4linux-ng ldapdomaindump:python3-ldapdomaindump smbclient:smbclient
  hashcat:hashcat john:john hydra:hydra crowbar:crowbar hashid:hashid hash-identifier:hash-identifier
  aircrack-ng:aircrack-ng hostapd:hostapd dnsmasq:dnsmasq lighttpd:lighttpd reaver:reaver nc:netcat-traditional
  wget:wget"

MODE=install PROFILE='' YES=0 START=1 AMASS=1 WARNINGS=()

# ── Mensajes ────────────────────────────────────────────────────────────────

if [ -t 1 ]; then BOLD=$'\e[1m' RED=$'\e[31m' GREEN=$'\e[32m' YELLOW=$'\e[33m' OFF=$'\e[0m'; else BOLD='' RED='' GREEN='' YELLOW='' OFF=''; fi
step() { printf '\n%s%s%s\n' "$BOLD" "$1" "$OFF"; }
ok() { printf '  %s✓%s %s\n' "$GREEN" "$OFF" "$1"; }
info() { printf '    %s\n' "$1"; }
warn() { printf '  %s!%s %s\n' "$YELLOW" "$OFF" "$1"; WARNINGS+=("$1"); }
die() { printf '\n%sNo se pudo continuar:%s %s\n' "$RED" "$OFF" "$1" >&2; exit 1; }

# Pregunta en la terminal aunque el script llegue por una tubería.
confirm() {
  [ "$YES" = 1 ] && return 0
  local answer=''
  { exec 3<>/dev/tty; } 2>/dev/null || die "hace falta una terminal para confirmar. Usa --yes para aceptar todo."
  printf '\n%s [S/n] ' "$1" >&3
  read -r answer <&3 || answer=n
  exec 3>&-
  case ${answer,,} in ''|s|si|sí|y|yes) return 0 ;; *) return 1 ;; esac
}

usage() {
  cat <<'HELP'
Instalador de Netspion para Kali Linux

  bash install.sh [opciones]

  --minimal         Solo el panel, sin herramientas de pentesting
  --full            Añade las herramientas que usa la CLI (Metasploit, contraseñas, AD, Wi-Fi)
  --no-amass-data   No descarga los datos de Amass (ocupan 1,9 GB)
  --yes             Acepta todo sin preguntar
  --no-start        No abre el panel al terminar
  --check           Muestra qué hay y qué falta, sin cambiar nada
  --update          Actualiza el código y las dependencias
  --uninstall       Quita Netspion y conserva resultados y herramientas
HELP
}

# ── Comprobaciones ──────────────────────────────────────────────────────────

have() { # en WSL el PATH incluye carpetas de Windows, que no cuentan
  local path
  path=$(PATH=$PATH:/usr/sbin:/sbin command -v "$1" 2>/dev/null) && [[ $path != /mnt/* ]]
}
is_wsl() { grep -qi microsoft /proc/version 2>/dev/null; }
as_root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi; }
python_ok() { have python3 && python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; }

check_system() {
  step "Sistema"
  [ "$(uname -s)" = Linux ] || die "este instalador es para Kali Linux. En Windows usa install.ps1."
  local id='' name=desconocido
  if [ -r /etc/os-release ]; then id=$(. /etc/os-release && echo "${ID:-}"); name=$(. /etc/os-release && echo "${PRETTY_NAME:-$ID}"); fi
  [ "$id" = kali ] || die "este sistema es $name. Netspion usa los paquetes de Kali Linux; instálalo en Kali (equipo, máquina virtual o WSL)."
  ok "$name$(is_wsl && echo ' en WSL')"
  [ -z "${SUDO_USER:-}" ] || [ "$(id -u)" != 0 ] || die "ejecútalo con tu usuario, sin sudo. Pedirá la contraseña solo cuando haga falta."
  if is_wsl && ! uname -r | grep -q WSL2; then warn "WSL 1 no permite algunos escaneos de Nmap. En Windows: wsl --set-version ${WSL_DISTRO_NAME:-kali-linux} 2"; fi
}

# Rellena MISSING con los paquetes que faltan para el perfil elegido.
find_missing() {
  local pair tools=$BASE_TOOLS
  [ "$PROFILE" = minimal ] || tools+=" $PANEL_TOOLS"
  [ "$PROFILE" != full ] || tools+=" $CLI_TOOLS"
  MISSING=()
  for pair in $tools; do
    have "${pair%%:*}" || [[ " ${MISSING[*]:-} " == *" ${pair#*:} "* ]] || MISSING+=("${pair#*:}")
  done
  python3 -c 'import ensurepip, venv' 2>/dev/null || MISSING+=(python3-venv)
  [ "$PROFILE" = minimal ] || [ -d /usr/share/seclists ] || MISSING+=(seclists)
}

needs_amass_data() { [ "$PROFILE" != minimal ] && [ "$AMASS" = 1 ] && [ ! -s $AMASS_DATA/parser_model_file_version ]; }
templates_dir() { local d; for d in "$HOME/nuclei-templates" "$HOME/.local/nuclei-templates"; do [ -d "$d" ] && { echo "$d"; return; }; done; return 1; }

# El código: esta misma carpeta si es una copia completa, o una propia. Una copia
# en el disco de Windows es lenta y no conserva permisos, así que no se usa.
locate_app() {
  local here
  here=$(cd "$(dirname "${BASH_SOURCE[0]:-/nada/x}")" 2>/dev/null && pwd -P) || here=''
  APP=$DATA/app
  if [ -n "$here" ] && [ -f "$here/dashboard/server.py" ] && [ -f "$here/main.py" ] && [[ $here != /mnt/* ]]; then APP=$here; fi
}

modules_ok() { (cd "$APP" && "$VENV/bin/python" -c 'import cmd2, impacket, psycopg2, scapy, termcolor, yaml, dashboard.server') >/dev/null 2>&1; }

check_only() {
  check_system
  step "Programas"
  find_missing
  if [ ${#MISSING[@]} = 0 ]; then ok "Todo instalado (perfil $PROFILE)"; else warn "Faltan: ${MISSING[*]}"; fi
  needs_amass_data && warn "Faltan los datos de Amass"
  if [ "$PROFILE" != minimal ]; then templates_dir >/dev/null && ok "Plantillas de Nuclei" || warn "Faltan las plantillas de Nuclei"; fi
  step "Netspion"
  if [ -f "$APP/dashboard/server.py" ]; then ok "Código en $APP"; else warn "El código no está descargado"; fi
  if modules_ok; then ok "Dependencias de Python"; else warn "Faltan dependencias de Python"; fi
  if [ -x "$BIN" ]; then ok "Comando $BIN"; else warn "Falta el comando netspion"; fi
  if [ -f "$CONF" ]; then ok "Resultados en $(results_dir)"; else warn "Falta la configuración"; fi
  if [ ${#WARNINGS[@]} -gt 0 ]; then printf '\nPara completarlo: bash install.sh\n'; return 1; fi
  printf '\nTodo listo. Abre el panel con: netspion\n'
}

# ── Instalación ─────────────────────────────────────────────────────────────

install_packages() {
  step "Programas"
  find_missing
  if [ ${#MISSING[@]} = 0 ]; then ok "No falta ninguno"; return; fi
  info "Faltan ${#MISSING[@]}: ${MISSING[*]}"
  [ "$(id -u)" = 0 ] || have sudo || die "hace falta sudo, o ejecutarlo como root."
  info "Actualizo la lista de paquetes de Kali; puede pedir tu contraseña."
  as_root apt-get update -q >/dev/null || die "apt no pudo actualizar la lista de paquetes. Revisa la conexión; si el error habla de una firma o NO_PUBKEY, actualiza antes el paquete kali-archive-keyring."
  local package found=() size
  for package in "${MISSING[@]}"; do
    if [ -n "$(apt-cache madison "$package" 2>/dev/null)" ]; then found+=("$package"); else warn "Kali no ofrece el paquete $package"; fi
  done
  [ ${#found[@]} -gt 0 ] || die "no se encontró ningún paquete. Revisa /etc/apt/sources.list."
  size=$(LC_ALL=C as_root apt-get install --assume-no "${found[@]}" 2>/dev/null | grep -E '^(Need to get|After this|  Download size|  Space needed)' | sed 's/^ */    /')
  [ -z "$size" ] || printf '%s\n' "$size"
  confirm "¿Instalar estos paquetes?" || die "cancelado. No se instaló nada."
  if ! as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -q "${found[@]}"; then
    warn "La instalación conjunta falló; pruebo los paquetes uno a uno"
    for package in "${found[@]}"; do
      as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$package" >/dev/null 2>&1 || warn "No se pudo instalar $package. Prueba: sudo apt full-upgrade, y repite"
    done
  fi
  hash -r
  { have git && python_ok && python3 -c 'import ensurepip, venv'; } 2>/dev/null || die "faltan git, Python 3.10 o python3-venv. Sin ellos el panel no funciona."
  ok "Programas instalados"
}

install_code() {
  step "Netspion"
  if [ "$APP" != "$DATA/app" ]; then ok "Uso esta copia: $APP"
  elif [ -d "$APP/.git" ]; then update_code
  else
    mkdir -p "$DATA" && git clone -q --depth 1 "$REPO" "$APP" || die "no se pudo descargar $REPO."
    ok "Código descargado en $APP"
  fi
}

update_code() {
  if git -C "$APP" pull -q --ff-only; then ok "Código actualizado ($(git -C "$APP" log -1 --format=%h))"
  else warn "No se pudo actualizar el código de $APP; sigo con la versión que hay"; fi
}

install_python() {
  if modules_ok && "$VENV/bin/python" -m pip install -q --disable-pip-version-check -r "$APP/requirements.txt" >/dev/null 2>&1; then ok "Dependencias de Python al día"; return; fi
  info "Instalo las dependencias de Python en un entorno propio"
  # Tras cambiar la versión de Python de Kali, el entorno anterior ya no sirve.
  python3 -m venv --clear "$VENV" || die "no se pudo crear el entorno de Python en $VENV."
  "$VENV/bin/python" -m pip install -q --disable-pip-version-check -r "$APP/requirements.txt" || die "pip no pudo instalar las dependencias. Revisa la conexión y repite."
  modules_ok || die "las dependencias se instalaron pero Netspion no carga."
  ok "Dependencias de Python"
}

install_data() {
  [ "$PROFILE" = minimal ] && return
  step "Datos de las herramientas"
  if templates_dir >/dev/null; then ok "Plantillas de Nuclei"
  elif have nuclei; then
    info "Descargo las plantillas de Nuclei"
    timeout 900 nuclei -update-templates >/dev/null 2>&1 </dev/null
    if templates_dir >/dev/null; then ok "Plantillas de Nuclei"; else warn "No se descargaron las plantillas de Nuclei. Prueba: nuclei -update-templates"; fi
  fi
  if ! needs_amass_data; then [ "$AMASS" = 0 ] || ok "Datos de Amass"
  elif have libpostal_data; then
    if confirm "¿Descargar los datos que necesita Amass? Ocupan 1,9 GB."; then
      as_root mkdir -p $AMASS_DATA
      as_root libpostal_data download all $AMASS_DATA >/dev/null 2>&1 </dev/null
      if needs_amass_data; then warn "No se descargaron los datos de Amass. Prueba: sudo libpostal_data download all $AMASS_DATA"; else ok "Datos de Amass"; fi
    else info "Omitido: Amass no funcionará hasta descargarlos"; fi
  fi
  if have wpscan; then timeout 300 wpscan --update --no-banner >/dev/null 2>&1 </dev/null && ok "Base de datos de WPScan" || warn "No se actualizó WPScan. Prueba: wpscan --update"; fi
}

results_dir() { (set -a; [ ! -f "$CONF" ] || . "$CONF"; printf '%s' "${NETSPION_RESULTS_DIR:-$HOME/netspion}"); }

write_file() { # ruta, permisos; el contenido llega por la entrada
  mkdir -p "$(dirname "$1")" && cat >"$1.nuevo" && chmod "$2" "$1.nuevo" && mv -f "$1.nuevo" "$1" || die "no se pudo escribir $1."
}

configure() {
  step "Configuración"
  if [ ! -f "$CONF" ]; then
    printf '# Variables de Netspion. Edita este archivo para cambiarlas.\nNETSPION_RESULTS_DIR=${NETSPION_RESULTS_DIR:-%q}\n' "$HOME/netspion" | write_file "$CONF" 600 || exit 1
  fi
  local results; results=$(results_dir)
  mkdir -p "$results" && chmod 700 "$results" || die "no se puede usar la carpeta de resultados $results."
  ok "Resultados en $results"
  mkdir -p "$DATA" && printf '%s\n' "$PROFILE" >"$DATA/profile"
  launcher | write_file "$BIN" 755 || exit 1
  printf '[Desktop Entry]\nType=Application\nName=Netspion\nComment=Panel de pentesting\nExec=env NETSPION_PAUSE=1 "%s"\nIcon=utilities-terminal\nTerminal=true\nCategories=Security;\n' "$BIN" | write_file "$DESKTOP" 644 || exit 1
  ok "Comando netspion y entrada en el menú de aplicaciones"
  case :$PATH: in *":$HOME/.local/bin:"*) return ;; esac
  local rc=$HOME/.bashrc; [[ ${SHELL:-} != */zsh ]] || rc=$HOME/.zshrc
  grep -qs '# netspion' "$rc" || printf '\nexport PATH="$HOME/.local/bin:$PATH"  # netspion\n' >>"$rc"
  NEW_TERMINAL=1
}

launcher() {
  printf '#!/usr/bin/env bash\n# Creado por install.sh; se reescribe al actualizar.\nAPP=%q\nVENV=%q\nCONF=%q\n' "$APP" "$VENV" "$CONF"
  cat <<'LAUNCHER'
set -a
[ ! -f "$CONF" ] || . "$CONF"
set +a
command=${1:-panel}
[ $# -eq 0 ] || shift
case $command in
  -h|--help) command=help ;;
  -*) set -- "$command" "$@"; command=panel ;;
esac
cd "$APP" || exit 1
case $command in
  panel)
    "$VENV/bin/python" -m dashboard --open "$@"
    status=$?
    if [ $status -ne 0 ] && [ -n "${NETSPION_PAUSE:-}" ]; then read -r -p "Pulsa Intro para cerrar. " _; fi
    exit $status ;;
  cli) exec "$VENV/bin/python" main.py "$@" ;;
  check|update|uninstall) exec bash "$APP/install.sh" "--$command" "$@" ;;
  *) cat <<'HELP'
netspion              Abre el panel en el navegador (--port N para otro puerto)
netspion cli          Abre la consola
netspion check        Muestra qué hay instalado y qué falta
netspion update       Actualiza Netspion
netspion uninstall    Quita Netspion y conserva los resultados
HELP
    [ "$command" = help ] ;;
esac
LAUNCHER
}

# Abre un panel de prueba en un puerto libre y comprueba que responde.
prove() {
  step "Prueba final"
  (cd "$APP" && NETSPION_RESULTS_DIR=$(results_dir) timeout 60 "$VENV/bin/python" - <<'PROVE'
import json, threading, urllib.request
from dashboard.server import Dashboard
server = Dashboard(0)
threading.Thread(target=server.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{server.port}"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
assert b"Netspion" in opener.open(base, timeout=15).read()
request = urllib.request.Request(base + "/api/catalog", headers={"Cookie": f"{server.cookie}={server.session}"})
assert json.load(opener.open(request, timeout=30))["phases"]
PROVE
  ) || die "el panel no arranca. Mira el error de arriba."
  ok "El panel responde"
}

finish() {
  step "Instalación terminada"
  if [ ${#WARNINGS[@]} -gt 0 ]; then printf '  Quedó pendiente:\n'; printf '    - %s\n' "${WARNINGS[@]}"; fi
  printf '  Abrir el panel:  %snetspion%s\n  Más opciones:    netspion help\n' "$BOLD" "$OFF"
  [ -z "${NEW_TERMINAL:-}" ] || info "En esta terminal usa $BIN; en las nuevas basta con netspion."
  [ "$START" = 1 ] || return 0
  confirm "¿Abrir el panel ahora?" || return 0
  exec "$BIN"
}

uninstall() {
  step "Desinstalar"
  info "Se quita el comando, el entorno de Python y el código descargado por el instalador."
  info "Se conservan los resultados ($(results_dir)), la configuración y las herramientas de Kali."
  if [ -d "$DATA/app/.git" ] && [ -n "$(git -C "$DATA/app" status --porcelain 2>/dev/null)" ]; then warn "$DATA/app tiene cambios tuyos que se perderían"; fi
  confirm "¿Continuar?" || die "cancelado."
  cd / && rm -rf -- "$DATA/app" "$VENV" "$DATA/profile" "$BIN" "$DESKTOP"
  rmdir "$DATA" 2>/dev/null
  ok "Netspion desinstalado"
}

main() {
  local saved
  while [ $# -gt 0 ]; do
    case $1 in
      --minimal) PROFILE=minimal ;;
      --full) PROFILE=full ;;
      --no-amass-data) AMASS=0 ;;
      --yes|-y) YES=1 ;;
      --no-start) START=0 ;;
      --check|--update|--uninstall) MODE=${1#--} ;;
      --help|-h) usage; return ;;
      *) usage >&2; die "opción desconocida: $1" ;;
    esac
    shift
  done
  saved=$(cat "$DATA/profile" 2>/dev/null) || saved=''
  case $saved in minimal|panel|full) ;; *) saved=panel ;; esac
  PROFILE=${PROFILE:-$saved}
  locate_app
  case $MODE in
    check) check_only; return ;;
    uninstall) uninstall; return ;;
    update) # el resto lo hace el instalador que acaba de llegar
      [ -d "$APP/.git" ] || die "no hay una copia de Netspion que actualizar en $APP."
      step "Actualización"
      update_code
      [ "$YES" = 0 ] || set -- --yes
      exec bash "$APP/install.sh" --no-start "$@" ;;
  esac
  check_system
  install_packages
  install_code
  install_python
  install_data
  configure
  prove
  finish
}

main "$@"
