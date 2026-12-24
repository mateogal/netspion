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
de los repositorios de Kali, de PyPI, de este repositorio y de los sitios oficiales de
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
nueva. Solo responde en tu equipo.

El recolector de la consola, `bloodhound` en `ad_hacking`, genera un ZIP en el formato de
esta versión. En BloodHound, cárgalo desde la sección de subida de archivos. Desde Windows
lo encuentras en `\\wsl.localhost\kali-linux`, dentro de la carpeta de resultados.

- Deja abierta la ventana mientras lo uses. Si la cerraste en Linux, usa
  `netspion bloodhound stop`.
- Usa el puerto 8080, el mismo que Burp Suite: cierra uno o cambia el puerto de Burp.
- Desinstalar Netspion no borra BloodHound ni sus datos.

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

`.github/workflows/installer.yml` hace la instalación completa en un Kali vacío y en Windows
con WSL, y abre BloodHound allí, cada vez que cambia el instalador. Al añadir una herramienta al panel,
inclúyela en `PANEL_TOOLS` de `install.sh`; una prueba lo comprueba.
