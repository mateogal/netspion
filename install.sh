#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
# Instalador de Netspion para Kali y otros Linux: Debian, Ubuntu, Fedora, Arch y derivados.
#
#   bash install.sh            todo: panel, herramientas y BloodHound
#   bash install.sh --help     el resto de opciones
#
# Se puede repetir: solo instala lo que falta y nunca toca los resultados.
# Todo está dentro de funciones para que una descarga cortada no ejecute nada.

set -uo pipefail

REPO=${NETSPION_REPO:-https://github.com/mateogal/netspion.git}
DATA=${XDG_DATA_HOME:-$HOME/.local/share}/netspion
CONF=${XDG_CONFIG_HOME:-$HOME/.config}/netspion/env
BIN=$HOME/.local/bin/netspion
MENU=${XDG_DATA_HOME:-$HOME/.local/share}/applications
VENV=$DATA/venv
TOOLS=$DATA/tools
PATH=$TOOLS/bin:$PATH:/usr/bin/vendor_perl # aquí deja Arch cpanm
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
  bloodhound-ce-python:bloodhound-ce-python certipy-ad:certipy-ad enum4linux-ng:enum4linux-ng ldapdomaindump:python3-ldapdomaindump smbclient:smbclient
  hashcat:hashcat john:john hydra:hydra crowbar:crowbar hashid:hashid hash-identifier:hash-identifier
  aircrack-ng:aircrack-ng hostapd:hostapd dnsmasq:dnsmasq lighttpd:lighttpd reaver:reaver nc:netcat-traditional
  wget:wget"

# Fuera de Kali: lo que ofrece cada distribución («=paquete» no trae comando)...
APT_PANEL="nmap:nmap dig:bind9-dnsutils nslookup:bind9-dnsutils whois:whois dnsenum:dnsenum
  smbclient:smbclient nmblookup:samba-common-bin perl:perl ruby:ruby gcc:build-essential make:build-essential
  =ruby-dev =zlib1g-dev =libffi-dev =ca-certificates"
APT_CLI="hashcat:hashcat john:john hydra:hydra aircrack-ng:aircrack-ng hostapd:hostapd dnsmasq:dnsmasq-base
  lighttpd:lighttpd reaver:reaver nc:netcat-traditional wget:wget gpg:gnupg"
DNF_PANEL="nmap:nmap dig:bind-utils nslookup:bind-utils whois:whois dnsenum:dnsenum whatweb:whatweb
  smbclient:samba-client nmblookup:samba-client net:samba-common-tools perl:perl-interpreter ruby:ruby gem:rubygems
  gcc:gcc make:make =ruby-devel =redhat-rpm-config =zlib-devel =libffi-devel"
DNF_CLI="hashcat:hashcat john:john hydra:hydra aircrack-ng:aircrack-ng hostapd:hostapd dnsmasq:dnsmasq
  lighttpd:lighttpd reaver:reaver nc:nmap-ncat wget:wget2-wget gpg:gnupg2"
PACMAN_PANEL="nmap:nmap dig:bind nslookup:bind whois:whois smbclient:smbclient wpscan:wpscan perl:perl cpanm:cpanminus
  ruby:ruby gem:rubygems gcc:base-devel =perl-net-dns =perl-net-ip =perl-xml-writer"
PACMAN_CLI="hashcat:hashcat john:john hydra:hydra aircrack-ng:aircrack-ng hostapd:hostapd dnsmasq:dnsmasq
  lighttpd:lighttpd reaver:reaver nc:openbsd-netcat wget:wget msfconsole:metasploit"
# ...y lo que instala install_tools.py desde la fuente oficial de cada proyecto.
NATIVE_PANEL="theHarvester dnsenum dnsrecon enum4linux amass assetfinder sublist3r findomain subfinder getallurls gobuster
  ffuf nuclei httpx-toolkit katana wpscan whatweb wafw00f lbd commix gitleaks"
NATIVE_CLI="sqlmap searchsploit impacket-secretsdump responder netexec bloodhound-ce-python certipy-ad enum4linux-ng
  ldapdomaindump crowbar hashid hash-identifier"
MSF_URL=https://downloads.metasploit.com/data/releases/metasploit-framework
MSF_KEY=97B32012EA1176F053727A95C048F0B49DEEC457

MODE=install PROFILE='' YES=0 START=1 AMASS='' BLOODHOUND='' REFRESH=0 FAMILY='' SYSTEM='' WARNINGS=()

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
Instalador de Netspion para Kali, Debian, Ubuntu, Fedora, Arch y derivados

  bash install.sh [opciones]

  Sin opciones instala todo: panel, herramientas de la consola y BloodHound.

  --panel           Sin las herramientas de la consola (Metasploit, contraseñas, AD, Wi-Fi)
  --minimal         Solo el panel, sin herramientas de pentesting
  --full            Vuelve a la instalación completa
  --no-bloodhound   No instala BloodHound y su interfaz web
  --no-amass-data   En Kali, no descarga los datos de Amass (ocupan 1,9 GB)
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
has_systemd() { [ -d /run/systemd/system ]; }
is_wsl() { grep -qi microsoft /proc/version 2>/dev/null; }
as_root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi; }
python_ok() { have python3 && python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))'; }

detect_family() { # kali, apt, dnf o pacman; vacío si no es compatible
  [ -z "$SYSTEM" ] || return 0
  local release=${NETSPION_OS_RELEASE:-/etc/os-release} ids=''
  SYSTEM='Este sistema'
  if [ -r "$release" ]; then ids=$(. "$release" && echo " ${ID:-} ${ID_LIKE:-} "); SYSTEM=$(. "$release" && echo "${PRETTY_NAME:-${ID:-Este sistema}}"); fi
  case $ids in
    ' kali '*) FAMILY=kali ;;
    *' rhel '*|*' centos '*) ;; # no ofrecen la mayoría de las herramientas
    *' debian '*|*' ubuntu '*) FAMILY=apt ;;
    *' fedora '*) FAMILY=dnf ;;
    *' arch '*) FAMILY=pacman ;;
  esac
}

check_system() {
  step "Sistema"
  [ "$(uname -s)" = Linux ] || die "este instalador es para Linux. En Windows usa install.ps1."
  detect_family
  [ -n "$FAMILY" ] || die "$SYSTEM no está entre los sistemas compatibles: Kali, Debian 12, Ubuntu 22.04, Fedora, Arch, sus versiones posteriores y derivados."
  ok "$SYSTEM$(is_wsl && echo ' en WSL')"
  [ -z "${SUDO_USER:-}" ] || [ "$(id -u)" != 0 ] || die "ejecútalo con tu usuario, sin sudo. Pedirá la contraseña solo cuando haga falta."
  if is_wsl && ! uname -r | grep -q WSL2; then warn "WSL 1 no permite algunos escaneos de Nmap. En Windows: wsl --set-version ${WSL_DISTRO_NAME:-kali-linux} 2"; fi
}

# El paquete whatweb de Ubuntu 26.04 se instala pero no arranca.
works() { have "$1" && { [ "$1" != whatweb ] || whatweb --version >/dev/null 2>&1 </dev/null; }; }

package_installed() {
  case $FAMILY in
    kali|apt) dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'ok installed' ;;
    dnf) rpm -q --whatprovides "$1" >/dev/null 2>&1 ;;
    pacman) pacman -Q "$1" >/dev/null 2>&1 ;;
  esac
}

# Rellena MISSING con los paquetes que faltan para el perfil elegido, y NATIVE
# con las herramientas que hay que traer de su fuente oficial.
find_missing() {
  local pair name panel=$PANEL_TOOLS cli=$CLI_TOOLS tools=$BASE_TOOLS
  detect_family
  case $FAMILY in
    apt) panel=$APT_PANEL cli=$APT_CLI ;;
    dnf) panel=$DNF_PANEL cli=$DNF_CLI ;;
    pacman) panel=$PACMAN_PANEL cli=$PACMAN_CLI tools="git:git curl:curl python3:python" ;;
  esac
  [ "$PROFILE" = minimal ] || tools+=" $panel"
  [ "$PROFILE" != full ] || tools+=" $cli"
  MISSING=() NATIVE=()
  if wants_bloodhound; then
    if [ "$FAMILY" = kali ]; then tools+=" bloodhound-setup:bloodhound"
    elif ! have docker; then tools+=" podman:podman"; fi
  fi
  for pair in $tools; do
    if [[ $pair == =* ]]; then package_installed "${pair#=}"; else have "${pair%%:*}"; fi && continue
    name=${pair#*[:=]}
    [[ " ${MISSING[*]:-} " == *" $name "* ]] || MISSING+=("$name")
  done
  python3 -c 'import ensurepip, venv' 2>/dev/null || case $FAMILY in
    kali|apt) MISSING+=(python3-venv) ;;
    dnf) package_installed python3-pip || MISSING+=(python3-pip) ;;
  esac
  [ "$PROFILE" != minimal ] || return 0
  if [ "$FAMILY" = kali ]; then [ -d /usr/share/seclists ] || MISSING+=(seclists); return 0; fi
  for name in $NATIVE_PANEL $([ "$PROFILE" != full ] || echo "$NATIVE_CLI"); do
    # Lo que ofrece la distribución ya está en la otra lista.
    [[ " $(echo $tools) " == *" $name:"* ]] || works "$name" || NATIVE+=("$name")
  done
  [ -d /usr/share/seclists ] || [ -d "$TOOLS/src/seclists" ] || NATIVE+=(seclists)
  if [ "$PROFILE" = full ] && [ "$FAMILY" != pacman ] && ! have msfconsole; then NATIVE+=(metasploit); fi
}

wants_bloodhound() { [ "$PROFILE" != minimal ] && [ "$BLOODHOUND" = 1 ]; }
needs_amass_data() { detect_family; [ "$FAMILY" = kali ] && [ "$PROFILE" != minimal ] && [ "$AMASS" = 1 ] && [ ! -s $AMASS_DATA/parser_model_file_version ]; }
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
  if [ $((${#MISSING[@]} + ${#NATIVE[@]})) = 0 ]; then ok "Todo instalado (perfil $PROFILE)"; else warn "Faltan: ${MISSING[*]} ${NATIVE[*]}"; fi
  needs_amass_data && warn "Faltan los datos de Amass"
  if [ "$PROFILE" != minimal ]; then templates_dir >/dev/null && ok "Plantillas de Nuclei" || warn "Faltan las plantillas de Nuclei"; fi
  if wants_bloodhound && [ "$FAMILY" = kali ]; then if has_systemd; then ok "systemd, que necesita BloodHound"; else warn "Falta activar systemd para BloodHound"; fi; fi
  step "Netspion"
  if [ -f "$APP/dashboard/server.py" ]; then ok "Código en $APP"; else warn "El código no está descargado"; fi
  if modules_ok; then ok "Dependencias de Python"; else warn "Faltan dependencias de Python"; fi
  if [ -x "$BIN" ]; then ok "Comando $BIN"; else warn "Falta el comando netspion"; fi
  if [ -f "$CONF" ]; then ok "Resultados en $(results_dir)"; else warn "Falta la configuración"; fi
  if [ ${#WARNINGS[@]} -gt 0 ]; then printf '\nPara completarlo: bash install.sh\n'; return 1; fi
  printf '\nTodo listo. Abre el panel con: netspion\n'
}

# ── Instalación ─────────────────────────────────────────────────────────────

add_packages() {
  case $FAMILY in
    kali|apt) as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -q "$@" ;;
    dnf) as_root dnf install -y -q "$@" ;;
    # Sin -y ni -u: actualizar a medias un Arch lo rompe, y del todo lo decides tú.
    pacman) as_root pacman -S --needed --noconfirm --noprogressbar "$@" ;;
  esac
}

install_packages() {
  step "Programas"
  find_missing
  if [ $((${#MISSING[@]} + ${#NATIVE[@]})) = 0 ]; then ok "No falta ninguno"; return; fi
  if [ ${#NATIVE[@]} -gt 0 ]; then
    info "Tu distribución no ofrece estas ${#NATIVE[@]}; las traigo de su fuente oficial: ${NATIVE[*]}"
    info "Con la instalación completa ocupan unos 7 GB en $TOOLS."
  fi
  if [ ${#MISSING[@]} = 0 ]; then confirm "¿Instalarlas?" || die "cancelado. No se instaló nada."; return; fi
  info "Paquetes de $SYSTEM que faltan (${#MISSING[@]}): ${MISSING[*]}"
  [ "$(id -u)" = 0 ] || have sudo || die "hace falta sudo, o ejecutarlo como root."
  local package found=() size='' web=0
  if [ "$FAMILY" = kali ] || [ "$FAMILY" = apt ]; then
    info "Actualizo la lista de paquetes; puede pedir tu contraseña."
    as_root apt-get update -q >/dev/null || die "apt no pudo actualizar la lista de paquetes. Revisa la conexión; si el error habla de una firma o NO_PUBKEY, en Kali actualiza antes el paquete kali-archive-keyring."
    for package in "${MISSING[@]}"; do
      if [ -n "$(apt-cache madison "$package" 2>/dev/null)" ]; then found+=("$package"); else warn "$SYSTEM no ofrece el paquete $package"; fi
    done
    [ ${#found[@]} -gt 0 ] || die "no se encontró ningún paquete. Revisa los repositorios de apt; en Ubuntu hace falta «universe»."
    size=$(LC_ALL=C as_root apt-get install --assume-no "${found[@]}" 2>/dev/null | grep -E '^(Need to get|After this|  Download size|  Space needed)' | sed 's/^ */    /')
  else found=("${MISSING[@]}"); fi
  [ -z "$size" ] || printf '%s\n' "$size"
  confirm "¿Instalar estos paquetes?" || die "cancelado. No se instaló nada."
  # Debian y Ubuntu arrancan un servidor web al instalarlo; aquí solo hace falta el programa.
  if [ "$FAMILY" = apt ] && has_systemd && [[ " ${found[*]} " == *' lighttpd '* ]]; then web=1; as_root systemctl mask -q lighttpd; fi
  if ! add_packages "${found[@]}"; then
    warn "La instalación conjunta falló; pruebo los paquetes uno a uno"
    for package in "${found[@]}"; do
      add_packages "$package" >/dev/null 2>&1 || warn "No se pudo instalar $package. Actualiza el sistema y repite"
    done
  fi
  if [ $web = 1 ]; then as_root systemctl unmask -q lighttpd; as_root systemctl disable -q lighttpd 2>/dev/null; fi
  hash -r
  { have git && python_ok && python3 -c 'import ensurepip, venv'; } 2>/dev/null || die "faltan git, Python 3.10 o su módulo venv. Sin ellos el panel no funciona. Si el sistema está desactualizado, actualízalo y repite."
  ok "Programas instalados"
}

# Metasploit publica su propio repositorio, firmado, para apt y dnf.
install_metasploit() {
  local folder file=/etc/apt/sources.list.d/metasploit-framework.list key=/usr/share/keyrings/metasploit-framework.gpg failed=0
  folder=$(mktemp -d) || return 1
  if ! curl -fsSL -m 60 -o "$folder/key" https://apt.metasploit.com/metasploit-framework.gpg.key ||
    ! GNUPGHOME=$folder gpg --batch --show-keys --with-colons "$folder/key" 2>/dev/null | grep -q "^fpr:*$MSF_KEY:"; then
    rm -rf "$folder"; warn "La clave de Metasploit no es la esperada; no lo instalo"; return 1
  fi
  if [ "$FAMILY" = apt ]; then
    GNUPGHOME=$folder gpg --batch --yes --dearmor -o "$folder/key.gpg" "$folder/key" 2>/dev/null &&
      as_root install -D -m 644 "$folder/key.gpg" $key &&
      echo "deb [signed-by=$key] $MSF_URL/apt lucid main" | as_root tee $file >/dev/null &&
      as_root apt-get update -q -o Dir::Etc::sourcelist=$file -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 >/dev/null || failed=1
  else
    file=/etc/yum.repos.d/metasploit-framework.repo key=/etc/pki/rpm-gpg/RPM-GPG-KEY-Metasploit
    as_root install -D -m 644 "$folder/key" $key &&
      printf '[metasploit]\nname=Metasploit\nbaseurl=%s/rpm\ngpgcheck=1\ngpgkey=file://%s\nenabled=1\n' "$MSF_URL" $key | as_root tee $file >/dev/null || failed=1
  fi
  [ $failed = 1 ] || add_packages metasploit-framework >/dev/null || failed=1
  rm -rf "$folder"
  # Un repositorio que falla estropearía las próximas actualizaciones del sistema.
  if [ $failed = 1 ] || ! have msfconsole; then as_root rm -f $file $key; warn "No se pudo instalar Metasploit"; return 1; fi
  ok "Metasploit"
}

install_native() {
  [ "$FAMILY" != kali ] || return 0
  local line options=() names=()
  find_missing
  for line in "${NATIVE[@]}"; do [ "$line" = metasploit ] || names+=("$line"); done
  if [ $REFRESH = 1 ] && [ -d "$TOOLS" ]; then
    options=(--update)
    for line in $NATIVE_PANEL $NATIVE_CLI; do [ ! -e "$TOOLS/bin/$line" ] || names+=("$line"); done
    [ ! -d "$TOOLS/src/seclists" ] || names+=(seclists)
  fi
  [ ${#NATIVE[@]} -gt 0 ] || [ ${#names[@]} -gt 0 ] || return 0
  step "Herramientas de su fuente oficial"
  [[ " ${NATIVE[*]} " != *' metasploit '* ]] || install_metasploit
  [ ${#names[@]} -gt 0 ] || return 0
  info "Son ${#names[@]}; tarda varios minutos"
  while IFS= read -r line; do
    case $line in '+ '*) ok "${line#+ }" ;; '! '*) warn "${line#! }" ;; *) info "$line" ;; esac
  done < <(cd "$APP" && python3 install_tools.py --root "$TOOLS" "${options[@]}" "${names[@]}" 2>&1)
  hash -r
}

install_code() {
  step "Netspion"
  if [ "$APP" != "$DATA/app" ]; then ok "Uso esta copia: $APP"
  elif [ -d "$APP/.git" ]; then update_code
  else
    mkdir -p "$DATA" && git clone -q --depth 1 ${NETSPION_BRANCH:+--branch "$NETSPION_BRANCH"} "$REPO" "$APP" || die "no se pudo descargar $REPO."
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
  if ! needs_amass_data; then [ "$FAMILY" != kali ] || [ "$AMASS" = 0 ] || ok "Datos de Amass"
  elif have libpostal_data; then
    if confirm "¿Descargar los datos que necesita Amass? Ocupan 1,9 GB."; then
      as_root mkdir -p $AMASS_DATA
      as_root libpostal_data download all $AMASS_DATA >/dev/null 2>&1 </dev/null
      if needs_amass_data; then warn "No se descargaron los datos de Amass. Prueba: sudo libpostal_data download all $AMASS_DATA"; else ok "Datos de Amass"; fi
    else info "Omitido: Amass no funcionará hasta descargarlos"; fi
  fi
  if have wpscan; then timeout 300 wpscan --update --no-banner >/dev/null 2>&1 </dev/null && ok "Base de datos de WPScan" || warn "No se actualizó WPScan. Prueba: wpscan --update"; fi
}

# BloodHound usa servicios del sistema. En WSL hay que pedir systemd en wsl.conf
# y reiniciar la distribución, cosa que hace install.ps1 desde Windows.
prepare_services() {
  [ "$FAMILY" = kali ] && wants_bloodhound && ! has_systemd || return 0
  if ! is_wsl; then warn "Este sistema no usa systemd: BloodHound no podrá arrancar"; return; fi
  if ! grep -Eqs '^[[:space:]]*systemd[[:space:]]*=[[:space:]]*true' /etc/wsl.conf; then
    local new; new=$(mktemp) || die "no se pudo crear un archivo temporal."
    python3 - >"$new" <<'WSLCONF' || die "no se pudo leer /etc/wsl.conf."
import re
from pathlib import Path
path = Path("/etc/wsl.conf")
text = path.read_text() if path.exists() else ""
text = re.sub(r"(?mi)^[ \t]*systemd[ \t]*=.*\n?", "", text)
if re.search(r"(?mi)^[ \t]*\[boot\]", text):
    text = re.sub(r"(?mi)^([ \t]*\[boot\].*)$", r"\1\nsystemd=true", text, count=1)
else:
    text = text.rstrip() + "\n\n[boot]\nsystemd=true\n"
print(text.strip())
WSLCONF
    [ ! -f /etc/wsl.conf ] || as_root cp -n /etc/wsl.conf /etc/wsl.conf.antes-de-netspion
    as_root install -m 644 "$new" /etc/wsl.conf || die "no se pudo escribir /etc/wsl.conf."
    rm -f "$new"
  fi
  ok "systemd activado; funciona al reiniciar esta distribución"
  [ -n "${NETSPION_FROM_WINDOWS:-}" ] || warn "Para usar BloodHound, ejecuta en Windows: wsl --terminate ${WSL_DISTRO_NAME:-kali-linux}"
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
  mkdir -p "$DATA" && printf '%s bloodhound=%s amass=%s\n' "$PROFILE" "$BLOODHOUND" "$AMASS" >"$DATA/profile"
  launcher | write_file "$BIN" 755 || exit 1
  desktop_entry Netspion 'Panel de pentesting' panel | write_file "$MENU/netspion.desktop" 644 || exit 1
  if wants_bloodhound; then desktop_entry BloodHound 'Interfaz de BloodHound CE' bloodhound | write_file "$MENU/netspion-bloodhound.desktop" 644 || exit 1; fi
  ok "Comando netspion y entrada en el menú de aplicaciones"
  if [ "$FAMILY" != kali ] && [ -n "$FAMILY" ] && wants_bloodhound; then
    info "Descargo BloodHound"
    "$BIN" bloodhound prepare >/dev/null 2>&1 </dev/null && ok "BloodHound" || warn "BloodHound se descargará al abrirlo: netspion bloodhound"
  fi
  case :$PATH: in *":$HOME/.local/bin:"*) return ;; esac
  local rc=$HOME/.bashrc; [[ ${SHELL:-} != */zsh ]] || rc=$HOME/.zshrc
  grep -qs '# netspion' "$rc" || printf '\nexport PATH="$HOME/.local/bin:$PATH"  # netspion\n' >>"$rc"
  NEW_TERMINAL=1
}

desktop_entry() {
  printf '[Desktop Entry]\nType=Application\nName=%s\nComment=%s\nExec=env NETSPION_PAUSE=1 "%s" %s\nIcon=utilities-terminal\nTerminal=true\nCategories=Security;\n' "$1" "$2" "$BIN" "$3"
}

launcher() {
  printf '#!/usr/bin/env bash\n# Creado por install.sh; se reescribe al actualizar.\nAPP=%q\nVENV=%q\nCONF=%q\nDATA=%q\n' "$APP" "$VENV" "$CONF" "$DATA"
  cat <<'LAUNCHER'
set -a
[ ! -f "$CONF" ] || . "$CONF"
set +a
# Algunas herramientas están en sbin, que Debian no incluye para un usuario normal.
export PATH="$DATA/tools/bin:$PATH:/usr/sbin:/sbin"
command=${1:-panel}
[ $# -eq 0 ] || shift
case $command in
  -h|--help) command=help ;;
  -*) set -- "$command" "$@"; command=panel ;;
esac
cd "$APP" || exit 1

as_root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi; }
leave() { # mensaje; con acceso directo la ventana se cerraría sin poder leerlo
  printf '\n%s\n' "$1" >&2
  [ -z "${NETSPION_PAUSE:-}" ] || read -r -p "Pulsa Intro para cerrar. " _
  exit 1
}
open_url() {
  if [ -n "${WSL_DISTRO_NAME:-}" ]; then /mnt/c/Windows/System32/rundll32.exe url.dll,FileProtocolHandler "$1"
  elif [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then xdg-open "$1"; fi >/dev/null 2>&1 &
}
# Fuera de Kali, BloodHound se usa con las imágenes oficiales de su fabricante,
# en Docker o Podman. Los tres comparten red y solo se publica el puerto local 8080.
find_engine() {
  if [ -n "${NETSPION_CONTAINERS:-}" ]; then ENGINE=("$NETSPION_CONTAINERS")
  elif command -v docker >/dev/null && docker info >/dev/null 2>&1; then ENGINE=(docker)
  elif command -v podman >/dev/null; then ENGINE=(podman)
  elif command -v docker >/dev/null; then ENGINE=(as_root docker)
  else leave "BloodHound necesita Docker o Podman. Instálalo con: bash $APP/install.sh"; fi
}
GRAPH_IMAGE=docker.io/library/neo4j:4.4.42 DB_IMAGE=docker.io/library/postgres:18 APP_IMAGE=docker.io/specterops/bloodhound:9
SETTINGS=$DATA/bloodhound.env
remove_containers() { local name; for name in app db graph; do "${ENGINE[@]}" stop -t 30 "netspion-bh-$name"; "${ENGINE[@]}" rm -f "netspion-bh-$name"; done >/dev/null 2>&1; }
start_containers() {
  local secret tries=0
  if [ ! -s "$SETTINGS" ]; then
    secret() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }
    local graph db; graph=$(secret 16) db=$(secret 16)
    (umask 077; printf '%s\n' "NEO4J_AUTH=neo4j/$graph" POSTGRES_USER=bloodhound POSTGRES_DB=bloodhound "POSTGRES_PASSWORD=$db" \
      "bhe_database_connection=user=bloodhound password=$db dbname=bloodhound host=127.0.0.1" \
      "bhe_neo4j_connection=neo4j://neo4j:$graph@127.0.0.1:7687/" "bhe_default_admin_password=Bh-$(secret 8)" >"$SETTINGS")
  fi
  remove_containers
  "${ENGINE[@]}" run -d --name netspion-bh-graph --env-file "$SETTINGS" -e NEO4J_dbms_default__listen__address=127.0.0.1 \
    -p 127.0.0.1:8080:8080 -v netspion-bh-graph:/data $GRAPH_IMAGE >/dev/null &&
    "${ENGINE[@]}" run -d --name netspion-bh-db --env-file "$SETTINGS" --network container:netspion-bh-graph \
      -v netspion-bh-db:/var/lib/postgresql $DB_IMAGE -c listen_addresses=127.0.0.1 >/dev/null || return 1
  until "${ENGINE[@]}" exec netspion-bh-db pg_isready -q -h 127.0.0.1 -U bloodhound &&
    "${ENGINE[@]}" exec netspion-bh-graph wget -qO /dev/null http://127.0.0.1:7474; do
    tries=$((tries + 1)); [ $tries -lt 120 ] || return 1; sleep 1
  done >/dev/null 2>&1
  "${ENGINE[@]}" run -d --name netspion-bh-app --env-file "$SETTINGS" --network container:netspion-bh-graph $APP_IMAGE >/dev/null
}
contained_bloodhound() {
  local url=http://127.0.0.1:8080 tries=0 image
  find_engine
  case ${1:-} in
    prepare) for image in $GRAPH_IMAGE $DB_IMAGE $APP_IMAGE; do "${ENGINE[@]}" pull -q $image || exit 1; done; return ;;
    stop) printf '\nCierro BloodHound y sus bases de datos.\n'; remove_containers; return ;;
  esac
  remove_containers
  if (: </dev/tcp/127.0.0.1/8080) 2>/dev/null; then leave "El puerto 8080 está ocupado por otro programa, quizá Burp Suite. Ciérralo y repite."; fi
  echo "Arranco BloodHound; la primera vez tarda unos minutos."
  trap 'trap - INT TERM; contained_bloodhound stop; exit 0' INT TERM
  start_containers || { "${ENGINE[@]}" logs --tail 20 netspion-bh-graph >&2; remove_containers; leave "No arrancó. Mira el error de arriba."; }
  until curl -fs -o /dev/null "$url/ui/login"; do
    tries=$((tries + 1))
    [ $tries -lt 240 ] || { "${ENGINE[@]}" logs --tail 20 netspion-bh-app >&2; remove_containers; leave "No responde. Mira el error de arriba."; }
    sleep 1
  done
  printf '\nBloodHound: %s\nLa primera vez entra con admin / %s; te pedirá una contraseña nueva.\n' "$url" "$(sed -n 's/^bhe_default_admin_password=//p' "$SETTINGS")"
  printf 'Deja esta ventana abierta. Pulsa Ctrl+C para cerrarlo.\n'
  open_url "$url"
  while [ "$("${ENGINE[@]}" inspect -f '{{.State.Running}}' netspion-bh-app 2>/dev/null)" = true ]; do sleep 2 & wait $!; done
  leave "BloodHound se detuvo."
}
stop_bloodhound() {
  printf '\nCierro BloodHound y su base de datos.\n'
  as_root systemctl stop bloodhound
  as_root neo4j stop >/dev/null
}
bloodhound() {
  local url=http://127.0.0.1:8080 tries=0
  if ! command -v bloodhound-setup >/dev/null; then
    grep -qs '^ID=.*kali' "${NETSPION_OS_RELEASE:-/etc/os-release}" && leave "BloodHound no está instalado. Instálalo con: bash $APP/install.sh"
    contained_bloodhound "$@"; return
  fi
  [ -d /run/systemd/system ] || leave "BloodHound necesita systemd. En WSL, ejecuta en Windows: wsl --terminate ${WSL_DISTRO_NAME:-kali-linux}"
  if [ "${1:-}" = stop ]; then stop_bloodhound; return; fi
  if ! systemctl is-active -q bloodhound && (: </dev/tcp/127.0.0.1/8080) 2>/dev/null; then
    leave "El puerto 8080 está ocupado por otro programa, quizá Burp Suite. Ciérralo y repite."
  fi
  echo "Preparo BloodHound; la primera vez tarda unos minutos y puede pedir tu contraseña."
  as_root bloodhound-setup || leave "No se pudo preparar BloodHound. Mira el error de arriba."
  as_root systemctl start bloodhound || leave "No arrancó. Mira: sudo journalctl -u bloodhound"
  until curl -fs -o /dev/null "$url/ui/login"; do
    tries=$((tries + 1))
    [ $tries -lt 180 ] && ! systemctl is-failed -q bloodhound || leave "No responde. Mira: sudo journalctl -u bloodhound"
    sleep 1
  done
  printf '\nBloodHound: %s\nLa primera vez entra con admin / admin; te pedirá una contraseña nueva.\n' "$url"
  printf 'Deja esta ventana abierta. Pulsa Ctrl+C para cerrarlo.\n'
  open_url "$url"
  # En WSL la distribución se apaga si no queda ningún programa abierto.
  trap 'trap - INT TERM; stop_bloodhound; exit 0' INT TERM
  while systemctl is-active -q bloodhound; do sleep 2 & wait $!; done
  leave "BloodHound se detuvo."
}

case $command in
  panel)
    "$VENV/bin/python" -m dashboard --open "$@"
    status=$?
    if [ $status -ne 0 ] && [ -n "${NETSPION_PAUSE:-}" ]; then read -r -p "Pulsa Intro para cerrar. " _; fi
    exit $status ;;
  cli) exec "$VENV/bin/python" main.py "$@" ;;
  bloodhound) bloodhound "$@" ;;
  check|update|uninstall) exec bash "$APP/install.sh" "--$command" "$@" ;;
  *) cat <<'HELP'
netspion              Abre el panel en el navegador (--port N para otro puerto)
netspion cli          Abre la consola
netspion bloodhound   Abre BloodHound en el navegador («stop» lo cierra)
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
  ! wants_bloodhound || printf '  Abrir BloodHound: netspion bloodhound\n'
  [ -z "${NEW_TERMINAL:-}" ] || info "En esta terminal usa $BIN; en las nuevas basta con netspion."
  [ "$START" = 1 ] || return 0
  confirm "¿Abrir el panel ahora?" || return 0
  exec "$BIN"
}

uninstall() {
  step "Desinstalar"
  info "Se quita el comando, el entorno de Python y el código descargado por el instalador."
  [ ! -d "$TOOLS" ] || info "También las herramientas que instaló en $TOOLS."
  info "Se conservan los resultados ($(results_dir)), la configuración, los paquetes del sistema y los datos de BloodHound."
  if [ -d "$DATA/app/.git" ] && [ -n "$(git -C "$DATA/app" status --porcelain 2>/dev/null)" ]; then warn "$DATA/app tiene cambios tuyos que se perderían"; fi
  confirm "¿Continuar?" || die "cancelado."
  cd / && rm -rf -- "$DATA/app" "$VENV" "$TOOLS" "$DATA/profile" "$BIN" "$MENU/netspion.desktop" "$MENU/netspion-bloodhound.desktop"
  rmdir "$DATA" 2>/dev/null
  ok "Netspion desinstalado"
}

main() {
  local saved
  while [ $# -gt 0 ]; do
    case $1 in
      --minimal) PROFILE=minimal ;;
      --panel) PROFILE=panel ;;
      --full) PROFILE=full BLOODHOUND=${BLOODHOUND:-1} AMASS=${AMASS:-1} ;;
      --no-bloodhound) BLOODHOUND=0 ;;
      --no-amass-data) AMASS=0 ;;
      --yes|-y) YES=1 ;;
      --no-start) START=0 ;;
      --refresh-tools) REFRESH=1 ;; # lo usa --update
      --check|--update|--uninstall) MODE=${1#--} ;;
      --help|-h) usage; return ;;
      *) usage >&2; die "opción desconocida: $1" ;;
    esac
    shift
  done
  saved=$(cat "$DATA/profile" 2>/dev/null) || saved=''
  # Lo que se eligió la última vez vale mientras no se pida otra cosa.
  if [ -z "$BLOODHOUND" ]; then [[ $saved == *bloodhound=0* ]] && BLOODHOUND=0 || BLOODHOUND=1; fi
  if [ -z "$AMASS" ]; then [[ $saved == *amass=0* ]] && AMASS=0 || AMASS=1; fi
  saved=${saved%% *}
  case $saved in minimal|panel|full) ;; *) saved=full ;; esac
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
      exec bash "$APP/install.sh" --no-start --refresh-tools "$@" ;;
  esac
  check_system
  install_packages
  install_code
  install_python
  install_native
  install_data
  prepare_services
  configure
  prove
  finish
}

main "$@"
