# Arquitectura de Netspion

Netspion es una CLI local para Kali Linux, cursos, CTF y laboratorios autorizados
como Hack The Box. Los módulos son adaptadores de herramientas externas: no se
reimplementan escáneres ni se ejecutan herramientas ofensivas durante los tests.

## Componentes

| Componente | Responsabilidad |
| --- | --- |
| main.py | Shell raíz y registro explícito de submenús |
| utils/base_shell.py | BaseShell, rutas de categoría, ayuda y ejecución común |
| services/ | Planificadores sin UI: construyen argv validado (PlannedCommand) sin ejecutar |
| utils/run_task.py | Validación argv, registro, observación, logs y parada |
| utils/scope.py | Alcance autorizado: política de objetivos por herramienta, aplicada en run_task |
| utils/terminal_worker.py | Proceso real en terminal, IPC y código de salida |
| utils/storage.py | Directorios privados, contención, escrituras atómicas y turnos entre programas |
| utils/network_session.py | Transacción y journal recuperable del AP |
| utils/download.py | Descarga temporal y verificación SHA-256 |
| utils/utils_shell.py | Comandos comunes de tareas y modo |
| utils/init.py | Diagnóstico no destructivo, sin instalaciones al importar |
| utils/projects.py | Proyectos de cliente: alcance, tareas, evidencias y hallazgos |
| utils/backup.py | Copias de proyectos en un archivo: guardarlas y recuperarlas sin confiar en su contenido |
| utils/cves.py | Vulnerabilidades publicadas (NVD, CISA, EPSS), caché y pruebas disponibles |
| utils/evidence.py | Lectura acotada y segura de logs para informes y panel |
| install.sh, install.ps1 | Instalación explícita del operador; el código Python nunca instala nada |
| install.sh, install.ps1, install_tools.py | Instaladores: Linux, Windows con WSL y herramientas que la distribución no ofrece |
| dashboard/ | Panel web local, solo biblioteca estándar; ver [panel](dashboard.md) |
| services/phases.py | Fases del pentest y perfiles de intensidad: solo datos sobre las acciones |
| dashboard/static/ | Interfaz sin dependencias: ui.js (piezas comunes), browse.js (clientes y búsqueda), home.js (inicio), cves.js (vulnerabilidades publicadas), app.js (un proyecto) |
| dashboard/launch_queue.py | Cola en memoria que lanza una fase con un máximo de tareas a la vez |
| Reporting/client_report.py | Informe HTML del proyecto, preparado para PDF |
| Reporting/reporting.py | Reportes y CSV desde el registro canónico |
| Wifi/portal.py | Sesiones aisladas y configuración del portal de laboratorio |

Los adaptadores se agrupan en ActiveDirectory, Evasion, Exploitation,
InformationGathering, Osint, Passwords, PostExploitation, WebHacking y Wifi.
Todos los shells, incluido el principal, heredan BaseShell y registran las
utilidades. El paquete utils no importa cmd2 ni scapy automáticamente; las
dependencias del núcleo se mantienen separadas de las de la CLI.

## Capa de servicio (services/)

`services/` desacopla la lógica de validación y construcción de `argv` de la
shell `cmd2`, para que tanto la CLI como el panel web local reutilicen
el mismo núcleo. Un *planificador* recibe parámetros explícitos (un dict, no los
atributos de un shell) y devuelve una o más `PlannedCommand` (argv validado,
directorio de logs opcional y cwd opcional). No importa `cmd2` ni ejecuta nada:
ejecutar sigue siendo responsabilidad exclusiva de `utils/run_task.py`.

`services.base` define `ParamSpec`, `ToolAction`, `ServiceModule`, el `REGISTRY`
global (una UI puede enumerar módulos, acciones y sus parámetros) y validadores
que rechazan valores vacíos o con caracteres de control antes de llegar a `argv`.
Los errores de entrada se señalan con `ToolInputError` y un mensaje accionable.

Cada `ToolAction` declara en `needs`, `accepts` y `tools` los parámetros que lee y los
programas que inicia; el panel dibuja sus formularios con eso y un test lo comprueba.

Un lanzamiento puede llevar un `LaunchContext` (proyecto y archivo de alcance). El panel
lo pasa en cada llamada; la CLI lo fija con `project use`. El proyecto queda en la
metadata de la tarea y sustituye al alcance global.

Los adaptadores portados declaran `service_module` y lanzan con
`BaseShell.run_action(accion, **extra)`, que toma los settables por nombre,
planifica y ejecuta mediante `run_task`. `extra` aporta lo que no es un settable
(prompts, argumentos). Portados: active_info, passive_info, evasion, osint y web.
SQLMap conserva `WebHacking/sqlmap_auto.py`, ya independiente de `cmd2`.
Pendientes, aún con la lógica en el shell: password_crack, exploitation,
postexploitation, ad y wifi. No aparecen en `REGISTRY`.

## Ejecución y fronteras

Los comandos son listas argv; se rechazan strings, listas anidadas y bytes NUL.
BaseShell.run registra una representación redactada y delega en run_task.
El parámetro cwd es independiente de la carpeta de logs: searchsploit_mirror
lo utiliza para copiar al directorio de resultados, no al cwd accidental del analista.

En background sobre Linux, un worker privado conserva el proceso real, crea un
grupo/sesión y guarda stdout/stderr separados. Conserva al líder sin recolectar
hasta detener y recolectar descendientes del mismo grupo; así no confunde la
salida del padre con la desaparición de toda la tarea. Un watcher ejecuta callbacks
de restauración al finalizar, incluso si falla la escritura de metadata.
stdin está cerrado: recoge previamente credenciales y utiliza terminal para
herramientas interactivas. Windows usa Popen directo para desarrollo; no se afirma
el mismo contrato de grupos/descendientes que en Linux.
Un daemon que ejecuta setsid o se mueve deliberadamente a otro grupo queda fuera
de ese contrato; usa variantes foreground de servicios gestionados. No se afirma
aislamiento equivalente a un contenedor ni un cgroup.

En terminal (Kali/Linux), el emulador abre terminal_worker.py sin interpolar
un script Bash. Un socket Unix privado transmite argv/entorno en memoria.
El worker crea un grupo para la herramienta, mantiene stdin de la terminal,
duplica stdout/stderr y publica PID real, marcador de inicio y exit code.
El launcher del emulador no determina el estado de la tarea. Un handshake
incompleto aborta al hijo. Windows admite background; terminal informa que
requiere Linux. stdout/stderr son pipes: herramientas de pantalla completa que
necesitan isatty(stdout) requieren un futuro modo PTY.

normalCapture/normalShell son fronteras síncronas para operaciones cortas y
explícitas (por ejemplo ip/iptables durante una transacción); no crean tareas.
No son sustitutos de BaseShell.run para trabajos largos.

## Estado persistente

NETSPION_RESULTS_DIR se lee al importar run_task. Predeterminados:
Linux /tmp/netspion; Windows %TEMP%/netspion. Define una ruta privada antes de iniciar.

Los JSON canónicos están SIEMPRE en processes/<task_id>.json; los logs van a
la categoría elegida. La identidad es task_id, no PID, por lo que reutilizar
un PID no elimina el historial. El lector solo acepta registros con schema
de ProcessRecord y nombres de logs correspondientes dentro de la raíz.

Estados: running, completed, failed, terminated y unknown. unknown no implica
éxito: se perdió observabilidad/código de salida. Los workers de Linux publican
el código final independientemente de la CLI, también en background. Si el worker
muere antes de publicarlo, no se inventa una salida exitosa. Sin identidad verificable
no se permite detener un PID restaurado; esto es especialmente relevante en Windows.
PID 0 es una tarea que terminó en otro equipo y llegó en una copia (`run_task.adopt`): no
tiene proceso aquí, nunca puede estar running y ninguna orden la busca por ese número.

results_dir es Path. resultsPath conserva un separador final por compatibilidad
con adaptadores antiguos; el código nuevo debe usar results_dir / nombre.

## Operaciones privilegiadas

El AP usa NetworkSession: valida antes de mutar, registra cada cambio antes de
aplicarlo, identifica reglas con comentario propio y puede restaurarse tras un
reinicio mediante journal. No sustituye snapshots globales ni mata procesos por nombre.
Ver [sesiones Wi-Fi](wifi-sessions.md).

El alcance autorizado se aplica en run_task mediante utils/scope.py; ver
[seguridad](security.md). La autorización real sigue siendo responsabilidad del operador.
