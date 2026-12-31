![Netspion](banner.gif)

# Netspion

Plataforma local para hacer pruebas de penetración autorizadas con las herramientas de
Kali, en Linux o Windows: organizas clientes y proyectos, lanzas las pruebas por fases desde el
navegador y generas el informe para el cliente.

*Local web panel and console to run authorized penetration tests with Kali Linux tools,
organized by client, from scoping to the final report. The interface is in Spanish.*

- **Inicio** con el estado de todos los clientes, gráficas de actividad e historial de lo hecho.
- **Clientes y proyectos** en carpetas, cada uno con su alcance, resultados e informe.
- **Pruebas por fases** con un clic: reconocimiento, escaneo, enumeración y análisis de
  vulnerabilidades. Tres perfiles de intensidad y comandos que puedes editar.
- **Vulnerabilidades publicadas** (CVE) desde CISA, NVD y EPSS: busca, elige y pruébalas
  contra el cliente con Nuclei o Nmap.
- **Alcance obligatorio**: antes de lanzar algo, comprueba que el objetivo esté
  autorizado y que la fecha no haya vencido.
- **Informe profesional** con hallazgos, CVSS v3.1 y las evidencias que elijas.
- **Consola** para el resto: explotación, contraseñas, Active Directory y Wi-Fi.

> [!WARNING]
> Úsalo solo en sistemas propios o con permiso escrito de su dueño, en CTF o en
> laboratorios como Hack The Box. Atacar sistemas ajenos sin permiso es delito en la
> mayoría de los países. Netspion ayuda a no salirse del alcance, pero la
> responsabilidad es de quien lo usa.

El proyecto sigue en desarrollo.

## Instalación

El instalador comprueba el sistema, muestra qué falta y cuánto ocupa, lo instala tras tu
confirmación y abre el panel. Si se corta, vuelve a ejecutarlo: continúa con lo que falte.

### Linux

Funciona en Kali, Debian 12, Ubuntu 22.04, Fedora, Arch, sus versiones posteriores y
derivados como Linux Mint. Con tu usuario, sin `sudo`; pedirá la contraseña cuando haga falta:

```bash
curl -fsSLO https://raw.githubusercontent.com/mateogal/netspion/master/install.sh
bash install.sh
```

### Windows 10 y 11

En PowerShell. Usa WSL, el Linux integrado en Windows, y lo instala junto con Kali si faltan:

```powershell
irm https://raw.githubusercontent.com/mateogal/netspion/master/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File install.ps1
```

1. Si no tenías WSL, acepta el permiso de administrador y el reinicio. El instalador sigue
   solo cuando vuelves a iniciar sesión.
2. Cuando Kali lo pida, crea un usuario y una contraseña. Después escribe `exit` para que
   el instalador siga.
3. Al terminar tendrás **Netspion** y **BloodHound** en el escritorio y en el menú Inicio.

### Qué se instala

| Linux | Windows | Contenido | Descarga aproximada en Kali |
| --- | --- | --- | --- |
| sin opciones | sin opciones | Todo: panel, herramientas y BloodHound | 2,3 GB, más los datos de Amass (1,9 GB en disco) |
| `--panel` | `-Panel` | Sin las herramientas de la consola | 1,2 GB, más los datos de Amass |
| `--minimal` | `-Minimal` | Solo el panel | Muy poca |

Fuera de Kali, las herramientas que tu distribución no ofrece se instalan de forma nativa
desde la fuente oficial de cada proyecto, en una carpeta propia.

Las demás opciones y dónde queda cada archivo están en la
[guía de instalación](DOCS/install.md).

## Guía rápida

Abre el panel con el acceso directo o escribiendo `netspion`. Se abre en tu navegador y
solo responde en tu propio equipo.

1. **Crea un proyecto** con el nombre del cliente. Los proyectos de un mismo cliente van
   en su carpeta.
2. **Define el alcance** en *Datos y alcance*: IP, redes o dominios autorizados y hasta
   qué fecha. Sin esto las pruebas quedan bloqueadas.
3. **Lanza las pruebas** en *Pruebas*. Elige un perfil (Sigiloso, Equilibrado o
   Exhaustivo) y ejecuta una herramienta, una fase entera o las fases 1 a 4. El icono de
   ajustes abre todos los parámetros y el comando, que puedes cambiar.
   En *CVE* (o en *Vulnerabilidades*, en el menú lateral) eliges vulnerabilidades concretas,
   por ejemplo las que se están explotando ahora, y las pruebas contra el cliente
   ([detalles](DOCS/dashboard.md#cve)).
4. **Sigue el avance** en la columna *Actividad* y revisa todo en *Resultados*. Abre uno,
   marca las líneas importantes y pulsa *Añadir al informe*.
5. **Registra los hallazgos** con su severidad, impacto, recomendación y evidencias.
6. **Entrega el informe**: en *Informe* completa los textos, ábrelo y guárdalo como PDF
   con la opción de imprimir del navegador.

Con **Ctrl+K** buscas cualquier proyecto, herramienta, resultado o hallazgo.

Para conservar un proyecto o seguir en otro equipo, su menú «⋮» tiene *Guardar copia…*: lo
guarda completo en un archivo. *Recuperar una copia…*, en el menú «⋮» de *Inicio*,
lo devuelve ([detalles](DOCS/dashboard.md#copias-de-seguridad)).

### Comandos

| Comando | Qué hace |
| --- | --- |
| `netspion` | Abre el panel; Ctrl+C lo cierra |
| `netspion cli` | Abre la consola |
| `netspion bloodhound` | Abre BloodHound en el navegador; Ctrl+C lo cierra |
| `netspion check` | Muestra qué hay instalado y qué falta |
| `netspion update` | Actualiza Netspion |
| `netspion uninstall` | Lo quita y conserva tus resultados |

Para trabajar desde la consola en un proyecto del panel:

```text
netspion cli
project                 lista los proyectos
project use <ID>        aplica su alcance y guarda ahí los resultados
project export <ID>     guarda una copia completa en un archivo
project import <FILE>   recupera los proyectos de una copia
help                    muestra los menús y comandos
```

Los resultados quedan en `~/netspion` (en Windows, dentro de Kali). Tanto ellos como las copias
contienen datos de tus clientes sin cifrar: guárdalos cifrados y no los subas a ningún repositorio.

## Documentación

| Para usarlo | Para desarrollar |
| --- | --- |
| [Instalación](DOCS/install.md) | [Arquitectura](DOCS/architecture.md) |
| [Panel e informes](DOCS/dashboard.md) | [Buenas prácticas](DOCS/best-practices.md) |
| [Consola y alcance](DOCS/workflow.md) | [Auditoría](DOCS/audit.md) |
| [Seguridad operativa](DOCS/security.md) | [Reglas para agentes](AGENTS.md) y [su contexto](DOCS/agent-context.md) |
| [Sesiones Wi-Fi](DOCS/wifi-sessions.md) | |

Las pruebas automáticas no lanzan herramientas ni tocan la red. Ejecútalas en tu equipo antes de
publicar un cambio; GitHub solo comprueba lo mínimo:

```bash
pip install -r requirements-dev.txt
git add -A
python tests/check.py
```

Una de ellas usa el panel en Chrome, Chromium o Edge sin abrir ventanas; si no hay ninguno, se
omite.

## Licencia

Netspion se hace por y para la comunidad. Es software libre bajo la
[GNU AGPL versión 3](LICENSE.md), con las [condiciones de autoría](NOTICE.md) que esa
licencia permite añadir. En resumen:

- **Úsalo gratis**, también en tus trabajos cobrados, y modifícalo a tu gusto. Los
  informes que hagas son tuyos.
- **Si lo compartes, sigue siendo libre**: Netspion y sus versiones modificadas se
  distribuyen con esta misma licencia y con su código fuente. Nadie puede cerrarlo.
- **Si ofreces por red una versión modificada**, da su código a quienes la usen.
- **No lo presentes como tuyo**: conserva la autoría y el enlace a este proyecto, indica
  qué versiones están modificadas y no uses el nombre Netspion para promocionar otro
  producto.
- Se ofrece sin ninguna garantía.

Si solo lo usas o lo cambias para ti, no tienes que publicar nada. Si lo mejoras, comparte
el cambio con un *pull request*: se publicará con esta misma licencia. Este resumen no
sustituye al texto de la licencia.

*Free software under the GNU AGPL v3 with [attribution terms](NOTICE.md): use it, change
it and share it, but keep it open and keep the credit.*

Las herramientas externas no forman parte de este repositorio y tienen su propia
licencia. Por ejemplo, WPScan se puede usar en pruebas de penetración, pero revenderlo u
ofrecerlo como servicio exige una licencia comercial. Las marcas e imágenes de terceros
pertenecen a sus dueños y la licencia de Netspion no las cubre.

## Créditos

Netspion coordina el trabajo de otros proyectos; todo el mérito es de sus autores.

<details>
<summary>Herramientas que utiliza</summary>

- [Metasploit](https://www.metasploit.com/)
- [SQLMap](https://sqlmap.org/)
- [Nmap](https://nmap.org)
- [Aircrack-ng](https://www.aircrack-ng.org)
- [TheHarvester](https://github.com/laramies/theHarvester)
- [Hashcat](https://hashcat.net/hashcat/)
- [JohnTheRipper](https://www.openwall.com/john/)
- Whois / Nslookup / DIG
- [Lighttpd](https://www.lighttpd.net/)
- [Impacket](https://github.com/fortra/impacket)
- [Responder](https://github.com/lgandx/Responder)
- [Subfinder](https://github.com/projectdiscovery/subfinder)
- [WhatWeb](https://github.com/urbanadventurer/WhatWeb)
- [GoBuster](https://github.com/OJ/gobuster)
- [Ffuf](https://github.com/ffuf/ffuf)
- [Commix](https://github.com/commixproject/commix)
- [Wafw00f](https://github.com/EnableSecurity/wafw00f)
- [LoadBalancing detector](https://github.com/craig/ge.mine.nu/blob/master/lbd/lbd.sh)
- [Git Leaks](https://github.com/gitleaks/gitleaks)
- [Amass](https://github.com/owasp-amass/amass)
- [Assetfinder](https://github.com/tomnomnom/assetfinder)
- [Sublist3r](https://github.com/aboul3la/Sublist3r)
- [Findomain](https://github.com/Findomain/Findomain)
- [gau](https://github.com/lc/gau)
- [dnsenum](https://github.com/fwaeytens/dnsenum)
- [dnsrecon](https://github.com/darkoperator/dnsrecon)
- [enum4linux](https://github.com/CiscoCXSecurity/enum4linux)
- [httpx](https://github.com/projectdiscovery/httpx)
- [Katana](https://github.com/projectdiscovery/katana)
- [WPScan](https://github.com/wpscanteam/wpscan)

</details>

<details>
<summary>Otras herramientas y sitios recomendados</summary>

- [Maltego](https://www.maltego.com/)
- [Burpsuite](https://portswigger.net/burp/communitydownload)
- [Nessus](https://www.tenable.com/products/nessus/nessus-essentials)
- [Fluxion](https://github.com/FluxionNetwork/fluxion)
- [Bloodhound](https://github.com/SpecterOps/BloodHound)
- [SysInternals](https://learn.microsoft.com/en-us/sysinternals/downloads/)
- [Mimikatz](https://github.com/ParrotSec/mimikatz)
- [Rubeus](https://github.com/GhostPack/Rubeus)
- [Covenant](https://github.com/cobbr/Covenant)
- [SecList](https://github.com/danielmiessler/SecLists)
- [OWASP ZAProxy](https://github.com/zaproxy/zaproxy)
- [Nikto](https://github.com/sullo/nikto)
- [Nuclei](https://github.com/projectdiscovery/nuclei)
- [The Fat Rat](https://github.com/screetsec/TheFatRat)
- [Local Tunnel](https://github.com/localtunnel/localtunnel)
- [Waf-Bypass](https://waf-bypass.com/)

</details>
