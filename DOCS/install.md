# Instalar Netspion en otro equipo

El instalador comprueba el sistema, descarga lo que falta, lo configura y abre el
panel. Puedes repetirlo cuando quieras: solo instala lo que falta y no toca los
resultados.

## Linux (equipo o máquina virtual)

```bash
curl -fsSLO https://raw.githubusercontent.com/mateogal/netspion/master/install.sh
bash install.sh
```

Ejecútalo con tu usuario, sin `sudo`: pide la contraseña solo para instalar paquetes.

| Sistema | Comprobado con una instalación completa |
| --- | --- |
| Kali | Sí |
| Debian | 12 y 13 |
| Ubuntu | 22.04, 24.04 y 26.04 |
| Fedora | Última versión |
| Arch | Actual |
| Derivados (Mint, Pop!_OS, Parrot, Manjaro…) | Se aceptan, sin comprobar uno a uno |

Red Hat, Rocky, Alma y openSUSE no son compatibles. En Arch, actualiza antes el sistema
con `sudo pacman -Syu`; el instalador no lo hace por ti.

### Fuera de Kali

Kali empaqueta todas las herramientas; las demás distribuciones, solo una parte. El
instalador usa los paquetes de tu sistema y trae el resto de su fuente oficial, sin
contenedores ni repositorios de Kali, que podrían dañar tu sistema:

| Origen | Herramientas |
| --- | --- |
| Versión publicada en GitHub, comprobando su SHA-256 | Nuclei, httpx, Katana, Subfinder, ffuf, Gobuster, Amass, gau, Gitleaks, Findomain, Assetfinder |
| Python, cada una en su entorno | theHarvester, dnsrecon, wafw00f, Sublist3r, sqlmap, Impacket, NetExec, Certipy, BloodHound CE (recolector), enum4linux-ng, ldapdomaindump, Crowbar, hashID |
| Repositorio de cada proyecto | Commix, Responder, enum4linux, lbd, SearchSploit, hash-identifier, SecLists, WhatWeb (menos en Fedora) y dnsenum (en Arch) |
| RubyGems | WPScan |
| Repositorio firmado de Rapid7 | Metasploit (en Arch, el paquete de la distribución) |

Todo queda en `~/.local/share/netspion/tools`, salvo Metasploit. `netspion update` también
las actualiza, y al desinstalar se borran. Diferencias con Kali:

- **BloodHound** solo lo publica su fabricante como contenedor, así que su interfaz usa las
  imágenes oficiales con Docker, si ya lo tienes, o con Podman. La contraseña inicial es
  aleatoria y aparece al abrirlo. El resto de herramientas es nativo.
- `crackmapexec` ejecuta NetExec, su continuación: el original ya no se mantiene.
- John the Ripper es la versión de tu distribución; la de Debian y Ubuntu admite menos
  formatos de *hash*.
- WPScan es la versión 3.8 en sistemas con un Ruby anterior a 3.3 (Debian 12, Ubuntu 22.04
  y 24.04).
- En ARM no hay versión oficial de Assetfinder.

## Windows 10 (2004 o posterior) y 11

En PowerShell:

```powershell
irm https://raw.githubusercontent.com/mateogal/netspion/master/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File install.ps1
```

Instala WSL y Kali si faltan, y crea accesos directos en el escritorio y el menú
Inicio. Si WSL no estaba, Windows pide permiso de administrador y hay que reiniciar: el
instalador lo ofrece y sigue solo cuando vuelves a iniciar sesión. Kali pide un usuario y
una contraseña nuevos; después escribe `exit` para que el instalador siga.

También comprueba la virtualización y el espacio libre, actualiza WSL si es antiguo, pasa
Kali a WSL 2 y activa `systemd`, que BloodHound necesita. Lo que modifica en
`/etc/wsl.conf` queda respaldado en `/etc/wsl.conf.antes-de-netspion`.

## Qué instala

| Opción | Contenido |
| --- | --- |
| (ninguna) | Todo: panel, herramientas del panel y de la consola (Metasploit, contraseñas, Active Directory, Wi-Fi), BloodHound con su interfaz, SecLists, plantillas de Nuclei, datos de Amass (1,9 GB) y base de WPScan |
| `--panel` / `-Panel` | Lo mismo, sin las herramientas de la consola |
| `--minimal` / `-Minimal` | Panel, Python y Git |

Otras opciones: `--no-bloodhound`, `--no-amass-data`, `--yes` (acepta todo), `--no-start`
y `--check` (solo mira). En Windows: `-NoBloodHound`, `-NoAmassData`, `-Yes`, `-NoStart`,
`-Check`. La elección se recuerda; `--full` / `-Full` vuelve a la instalación completa.

Antes de instalar paquetes muestra la lista y el tamaño, y pide confirmación. Todo viene
de los repositorios de tu sistema, de PyPI, de este repositorio y de los sitios oficiales de
cada herramienta. waybackurls no tiene paquete en Kali; gau consulta la misma fuente.

## Usarlo después

| Comando | Qué hace |
| --- | --- |
| `netspion` | Abre el panel en el navegador; Ctrl+C lo cierra |
| `netspion cli` | Abre la consola |
| `netspion bloodhound` | Abre BloodHound en el navegador; Ctrl+C lo cierra |
| `netspion check` | Muestra qué hay y qué falta |
| `netspion update` | Actualiza el código y las dependencias |
| `netspion uninstall` | Quita Netspion y conserva resultados y herramientas |

En Windows, `install.ps1 -Uninstall` quita también los accesos directos.

## BloodHound

Ábrelo con el acceso directo **BloodHound (Netspion)** o con `netspion bloodhound`. La
primera vez tarda unos minutos y pide la contraseña de tu usuario de Kali, porque arranca
servicios. Entra en `http://127.0.0.1:8080` con `admin` / `admin` y elige una contraseña
nueva. Solo responde en tu equipo. Fuera de Kali, usa la contraseña que muestra la ventana.

El recolector de la consola, `bloodhound` en `ad_hacking`, genera un ZIP en el formato de
esta versión. En BloodHound, cárgalo desde la sección de subida de archivos. Desde Windows
lo encuentras en `\\wsl.localhost\kali-linux`, dentro de la carpeta de resultados.

- Deja abierta la ventana mientras lo uses. Si la cerraste en Linux, usa
  `netspion bloodhound stop`.
- Usa el puerto 8080, el mismo que Burp Suite: cierra uno o cambia el puerto de Burp.
- Desinstalar Netspion no borra BloodHound ni sus datos. Fuera de Kali, para borrarlos:
  `docker volume rm netspion-bh-graph netspion-bh-db`, o lo mismo con `podman`. Haz esto
  también si pierdes la contraseña o el archivo `~/.local/share/netspion/bloodhound.env`.

## Módulo de Active Directory para PowerShell

Netspion no incluye la biblioteca de Microsoft. Si necesitas `Get-ADUser` y el resto de
comandos en un Windows de tu laboratorio, instala el módulo oficial (RSAT) desde un
PowerShell de administrador. En Windows 10 y 11 Pro, Enterprise o Education:

```powershell
Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
```

En Windows Server:

```powershell
Install-WindowsFeature RSAT-AD-PowerShell
```

En el equipo de un cliente, hazlo solo con su permiso y quítalo al terminar.

## Dónde queda cada cosa

- Resultados y proyectos: `~/netspion`, solo legible por tu usuario. Para cambiarlo,
  edita `~/.config/netspion/env`.
- Código: `~/.local/share/netspion/app`, o la carpeta desde la que ejecutaste
  `install.sh` si es una copia completa del repositorio.
- Python: entorno propio en `~/.local/share/netspion/venv`. No cambia el del sistema.
- Herramientas que no ofrece tu distribución: `~/.local/share/netspion/tools`.

El instalador no copia clientes ni proyectos de otro equipo. Para llevarlos usa una
[copia de seguridad](dashboard.md#copias-de-seguridad): guárdala en un equipo y recupérala en
el otro. Muévela por un medio cifrado: contiene datos de tus clientes.

## Mantenimiento

Prueba los cambios del instalador en tu equipo, en un contenedor o una máquina virtual vacíos;
`tests/tools_start.sh` arranca después cada herramienta. `.github/workflows/installer.yml` hace
la instalación completa en Kali, Debian, Ubuntu, Fedora y Arch y en Windows con WSL, y abre
BloodHound. Descarga varios GB, así que solo se lanza a mano. Al añadir una herramienta, inclúyela en
`PANEL_TOOLS` o `CLI_TOOLS` de `install.sh` y, para los demás Linux, en las listas `APT_`,
`DNF_` y `PACMAN_` o en `NATIVE_` e `install_tools.py`; una prueba lo comprueba. Findomain y
Assetfinder no publican sumas: su versión está fijada en `install_tools.py` y hay que
subirla a mano.
