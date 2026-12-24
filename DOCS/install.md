# Instalar Netspion en otro equipo

El instalador comprueba el sistema, descarga lo que falta, lo configura y abre el
panel. Puedes repetirlo cuando quieras: solo instala lo que falta y no toca los
resultados.

## Kali Linux (equipo o máquina virtual)

```bash
curl -fsSLO https://raw.githubusercontent.com/mateogal/netspion/master/install.sh
bash install.sh
```

Ejecútalo con tu usuario, sin `sudo`: pide la contraseña solo para instalar paquetes.

## Windows 10 (2004 o posterior) y 11

En PowerShell:

```powershell
irm https://raw.githubusercontent.com/mateogal/netspion/master/install.ps1 -OutFile install.ps1
powershell -ExecutionPolicy Bypass -File install.ps1
```

Instala WSL y Kali si faltan, y crea accesos directos en el escritorio y el menú
Inicio. Si WSL no estaba, Windows pide permiso de administrador y hay que reiniciar y
repetir la segunda línea. Kali pide un usuario y una contraseña nuevos; después escribe
`exit` para que el instalador siga.

## Qué instala

| Opción | Contenido |
| --- | --- |
| `--minimal` / `-Minimal` | Panel, Python y Git |
| (ninguna) | Además, las herramientas del panel, SecLists, plantillas de Nuclei, datos de Amass (1,9 GB) y la base de WPScan |
| `--full` / `-Full` | Además, las herramientas de la CLI: Metasploit, contraseñas, Active Directory y Wi-Fi |

Otras opciones: `--no-amass-data`, `--yes` (acepta todo), `--no-start` y `--check`
(solo mira). En Windows: `-NoAmassData`, `-Yes`, `-NoStart`, `-Check`.

Antes de instalar paquetes muestra la lista y el tamaño, y pide confirmación. Todo viene
de los repositorios de Kali, de PyPI, de este repositorio y de los sitios oficiales de
cada herramienta. waybackurls no tiene paquete en Kali; gau consulta la misma fuente.

## Usarlo después

| Comando | Qué hace |
| --- | --- |
| `netspion` | Abre el panel en el navegador; Ctrl+C lo cierra |
| `netspion cli` | Abre la consola |
| `netspion check` | Muestra qué hay y qué falta |
| `netspion update` | Actualiza el código y las dependencias |
| `netspion uninstall` | Quita Netspion y conserva resultados y herramientas |

En Windows, `install.ps1 -Uninstall` quita también los accesos directos.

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
- Python: entorno propio en `~/.local/share/netspion/venv`. No cambia el de Kali.

El instalador no copia clientes ni proyectos de otro equipo. Para llevarlos, copia
`~/netspion` por un medio cifrado: contiene datos de tus clientes.

## Mantenimiento

`.github/workflows/installer.yml` hace la instalación completa en un Kali vacío y la
mínima en Windows cada vez que cambia el instalador. Al añadir una herramienta al panel,
inclúyela en `PANEL_TOOLS` de `install.sh`; una prueba lo comprueba.
