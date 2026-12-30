# Uso, tareas y mantenimiento

## Preparar el laboratorio

Usa Kali Linux y una máquina/VM dedicada al laboratorio. Copia
DOCS/engagement-scope.example.yaml como DOCS/engagement-scope.local.yaml y declara ahí
laboratorio, caducidad y objetivos autorizados. Sin ese archivo, las herramientas que
alcanzan un objetivo quedan bloqueadas. Para tenerlo en otra ruta, por ejemplo uno por
cliente, usa NETSPION_SCOPE_FILE. El comando scope muestra lo que está vigente.
Para trabajo con clientes usa proyectos, cada uno con su alcance: ver [panel](dashboard.md).

Instala las dependencias Python en un entorno virtual y los binarios concretos
que necesites. Las herramientas externas son opcionales durante el desarrollo.
La ausencia de una herramienta se informa al lanzarla; importar el núcleo no
instala paquetes, modifica red ni requiere scapy/PostgreSQL.

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
export NETSPION_RESULTS_DIR="$HOME/netspion-labs/mi-laboratorio"
python main.py
```

No ejecutes toda la CLI como root salvo que el laboratorio realmente necesite
operaciones privilegiadas. No mezcles sesiones de distintos usuarios en /tmp/netspion:
la raíz debe pertenecer al usuario efectivo; se rechazan enlaces y propietarios ajenos.

## Ejecución

```text
exec_mode background
active_info
set network <IP_O_CIDR_AUTORIZADO>
service_scan
check_processes
process_data <TASK_ID> --lines 50
process_errors <TASK_ID>
end_process <TASK_ID>
```

Para herramientas con stdin interactivo, selecciona exec_mode terminal antes
de lanzarlas. Aliases: B=background, N=terminal. NETSPION_TERMINAL es una ruta
a un ejecutable de emulador, no una cadena de shell con argumentos.
Los builders admiten qterminal, x-terminal-emulator, gnome-terminal, konsole,
xterm y xfce4-terminal; su integración gráfica concreta debe probarse en Kali.
Se comprobó xterm 412 en Kali WSLg con stdin TTY real, stdout/stderr separados,
PID del hijo, código de salida y cancelación. Puedes repetirlo con
tests/validate_terminal_runtime.py --terminal /ruta/a/xterm; abre dos ventanas
breves e invoca únicamente Python inocuo.

Cerrar Netspion no detiene automáticamente todas las tareas background.
Usa check_processes y end_process antes de cerrar el laboratorio.
El AP es especial: salir de su submenú intenta restaurar la sesión de red.

## Comandos comunes

| Comando | Resultado |
| --- | --- |
| check_processes | Historial canónico con estado, PID, ID y modo |
| process_data ID [--follow] [--lines N] | Cola de stdout (hasta 1 MiB para lectura inicial) |
| process_errors ID [--follow] [--lines N] | Cola de stderr |
| end_process ID | Detiene el proceso/grupo registrado, no procesos por nombre |
| project [use ID \| new CLIENTE NOMBRE \| none] | Consulta o cambia el proyecto activo |
| project export ID\|all [ARCHIVO] | Guarda una copia completa de un proyecto, o de todos |
| project import ARCHIVO | Recupera los proyectos de una copia |
| exec_mode [background\|terminal] | Consulta o cambia el modo global |

Se acepta PID por compatibilidad; prefiere task_id para no confundir tareas históricas.
--follow vuelve al prompt al llegar al EOF de una tarea finalizada; Ctrl-C sale del visor.
Los logs de herramientas pueden contener resultados sensibles: revisa antes de compartir.
En Kali, NETSPION_LOG_LIMIT_BYTES limita cada archivo de proceso (64 MiB por
defecto, más marcador); el límite no detiene la herramienta ni sus archivos nativos.

## Resultados

```text
<results_root>/
  processes/<task_id>.json        # metadata canónica redactada
  <categoria>/<task_id>.out.log   # stdout privado
  <categoria>/<task_id>.err.log   # stderr privado
  <categoria>/...                 # resultados nativos de la herramienta
  projects/<id>/                  # datos de cada cliente, ver dashboard.md
  netspion.log                    # log de aplicación con rotación
  Reporting/report_*.md
  Reporting/tasks_*.csv
```

No se importan automáticamente los viejos JSON guardados en categorías antes del
refactor. Conservarlos no perjudica el nuevo registro; no copies JSON arbitrarios a
processes. El archivo config.json solo se usa si un consumidor invoca utils.settings.

## Comandos corregidos

- HTTPX usa -l para un archivo existente o -u para URL/dominio configurado. El binario
  es httpx-toolkit: en Kali, httpx es otro programa (un cliente HTTP de Python).
- gau ejecuta getallurls, el nombre del binario en el paquete de Kali.
- commix recibe --batch e --ignore-stdin; sin terminal, ignoraba la URL y esperaba una lista.
- katana usa -fs fqdn: por defecto también rastrea los demás subdominios.
- Los parámetros profesionales del panel existen en la CLI como ajustes: set speed 2.
- gitleaks usa --redact: indica archivo y línea, pero no escribe el secreto en logs ni informe.
- amass (versión 5) guarda los hallazgos en su propia base, no en un archivo: ejecuta
  amass y luego amass_names para listarlos. amass_intel ya no existe en esa versión.
  La primera vez, amass pide permisos de root para descargar datos de libpostal.
- dns_enum no usa --enum: consultaría whois y DNS inverso de rangos de red completos.
- gobuster dns usa --domain; en las versiones actuales -d es un retardo.
- fuzzing_req_file supone HTTPS; para un objetivo sin TLS, set request_proto http.
- vuln_scan y nse_http excluyen los scripts dos (nse_http también brute) y nse_all los
  broadcast, que alcanzan equipos fuera del alcance.
- Web incluye sqlmap [opciones]; el menú legacy también genera tareas gestionadas.
- Secretsdump desde hash requiere dominio, usuario, target_name o addr, y hash NT/LM:NT.
- AD recopila contraseñas con getpass antes del arranque no interactivo.
- Certipy auth requiere cert_file apuntando a un PFX, no usa hashes como certificado.
- Los comandos AD que crean archivos usan el cwd de su categoría. Define rutas
  absolutas para KRB5CCNAME si utilizas cachés Kerberos. targets_file debe ser un
  nombre nuevo dentro de la categoría; targets_input_file permite importar una
  lista existente de forma solo lectura. No se sobrescriben archivos de listas.
- httpsrv usa Python 3, addr/port y solo sirve HTTPServer bajo results_root.
- smbsrv crea SMBServer y respeta addr. Copia allí los archivos a transferir.
- searchsploit_mirror utiliza el cwd de la categoría.
- linux_enum/windows_enum son aliases de diagnóstico LOCAL explícito; no ejecutan
  comandos en el target remoto. Requieren confirmar LOCAL. Usa una sesión propia
  dentro de la máquina HTB para enumeración remota.

## Descargas y reportes

Antes de linpeas, winpeas, pspy, mimikatz, chisel o ligolo, configura
artifact_sha256 con el digest publicado por una fuente de confianza para ese
artefacto. El worker descarga a .part, verifica y publica sin sobrescribir.
No ejecuta ni marca ejecutable el archivo; no hay carrera wget/chmod.
ligolo proxy y ligolo agent son descargas separadas, con digest distinto.

generate_report produce metadata redactada. generate_report --include-output
añade hasta 16 KiB por stream y tarea: puede incluir secretos revelados por las
herramientas. export_csv usa campos correctamente entrecomillados y neutraliza
fórmulas. No exportes salida sin revisarla.

Ver [seguridad](security.md), [buenas prácticas](best-practices.md),
[Wi-Fi y recuperación](wifi-sessions.md) y [estado de auditoría](audit.md).
