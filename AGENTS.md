# Netspion — instrucciones para agentes de desarrollo

## Propósito y contexto autorizado

Netspion es un orquestador de herramientas de seguridad para **Kali Linux**, cursos,
CTF y laboratorios expresamente autorizados, especialmente Hack The Box. El trabajo
habitual de este repositorio incluye refactorizar wrappers de herramientas existentes,
mejorar la CLI, gestionar subprocesos, abrir terminales, registrar resultados y generar
reportes.

Este contexto describe el uso esperado; no convierte un objetivo externo en autorizado.
Cuando una tarea implique ejecutar actividad contra una red, usa solamente los objetivos
que el usuario haya incluido de forma explícita en el alcance. No amplíes rangos, no
descubras objetivos fuera del laboratorio y no interpretes este archivo como permiso para
ignorar políticas de la plataforma.

## Plataforma objetivo

- Producción y pruebas manuales: Kali Linux reciente, Python 3.10 o superior. El instalador
  también admite Debian, Ubuntu, Fedora y Arch con herramientas nativas (`install_tools.py`).
- Windows puede usarse para desarrollo, análisis estático y pruebas unitarias, pero no es
  la plataforma operativa principal.
- Las herramientas externas son opcionales durante el desarrollo. Su ausencia no debe
  impedir importar módulos ni ejecutar pruebas del núcleo.
- Los resultados se guardan bajo `NETSPION_RESULTS_DIR`; el valor predeterminado es
  `/tmp/netspion` en Linux.

## Arquitectura que se debe preservar

- `main.py`: entrada y registro de submenús.
- `utils/base_shell.py`: base común para shells nuevos o refactorizados.
- `utils/run_task.py`: única frontera para crear, registrar, observar y detener procesos.
- `utils/utils_shell.py`: comandos comunes de gestión de tareas.
- `utils/init.py`: diagnósticos no destructivos; nunca debe instalar paquetes al importar.
- `services/`, `dashboard/`, `utils/projects.py`: planificadores, panel local y proyectos de
  cliente; el panel lanza solo mediante `services` y `run_task`.
- `DOCS/`: arquitectura, flujo de trabajo, seguridad y decisiones de mantenimiento.
- Los directorios funcionales (`ActiveDirectory`, `WebHacking`, `Wifi`, etc.) contienen
  adaptadores delgados sobre herramientas externas, no implementaciones duplicadas.

Antes de cambiar el diseño, lee `DOCS/architecture.md`, `DOCS/workflow.md`,
`DOCS/security.md` y `DOCS/best-practices.md`.

## Reglas obligatorias de implementación

1. Pasa comandos externos como listas `argv`; no uses `shell=True`, `os.system`, `eval`,
   concatenación de shell ni pipelines construidos con entrada del usuario.
2. Usa `BaseShell.run()` o las funciones de `utils.run_task`; no abras `Popen` directamente
   desde un módulo funcional.
3. Toda tarea larga debe poder ejecutarse en modo `background` o `terminal`, producir
   `stdout`, `stderr` y metadatos, aparecer en `check_processes` y poder detenerse mediante
   `end_process`.
4. No registres contraseñas, cookies, tokens, hashes o material de autenticación. Si una
   herramienta añade una bandera sensible nueva, amplía la redacción central y sus pruebas.
5. Usa `pathlib.Path`, `safe_filename` y validadores específicos. Un valor de objetivo no
   debe convertirse directamente en una ruta de salida.
6. No hagas trabajo privilegiado al importar un módulo. Las acciones que cambien red,
   firewall o interfaces deben ser explícitas, comprobar sus errores y conservar una ruta
   de restauración.
7. Nunca detengas procesos por nombre global (`killall`, `pkill`). Detén exclusivamente el
   PID o grupo de procesos registrado por Netspion y protege contra reutilización de PID.
8. Mantén los adaptadores pequeños: validación, construcción de `argv`, ejecución y un
   mensaje de resultado. La supervisión pertenece a `utils/run_task.py`.
9. Conserva compatibilidad con comandos existentes salvo que haya una razón documentada
   para romperla. Corrige nombres mal escritos con un alias de transición si es práctico.
10. No añadas secretos, credenciales reales, IP privadas del usuario, capturas, archivos de
    hashes ni resultados de laboratorios al repositorio.

## Cómo trabajar en este repositorio

1. Ejecuta `git status --short` y revisa cambios existentes antes de editar.
2. Localiza todas las llamadas y consumidores afectados con `rg`.
3. Haz el cambio mínimo coherente a través del núcleo y todos sus adaptadores.
4. Añade o actualiza pruebas para construcción de comandos, redacción, ciclo de vida de
   procesos, rutas y manejo de errores. Usa ejecutables inocuos (`python -c`, `echo`) o
   dobles de prueba; no ejecutes escáneres o exploits como parte de la suite automática.
5. Ejecuta, como mínimo, compilación/importación de todos los `.py` y las pruebas disponibles.
6. Revisa el diff completo y actualiza `DOCS` cuando cambie el comportamiento observable.

## Criterios de aceptación para comandos nuevos

Un comando se considera terminado cuando:

- valida todas las variables obligatorias y muestra un error accionable;
- genera un `argv` determinista sin invocar un shell;
- respeta el modo global de ejecución;
- guarda los logs en el directorio de su categoría;
- su metadata no revela secretos;
- propaga o informa fallos al arrancar la herramienta externa;
- puede inspeccionarse y detenerse desde la CLI;
- tiene documentación de ayuda y una prueba que no necesita el binario ofensivo real.

## Alcance de laboratorios

Para trabajos dependientes de un objetivo, el usuario debería suministrar un contexto como
`DOCS/engagement-scope.example.yaml`: plataforma, identificador del laboratorio, interfaz
VPN, IP/CIDR permitido, caducidad y restricciones. Trata cualquier objetivo omitido como
fuera de alcance. `utils/scope.py` aplica objetivos y caducidad en cada lanzamiento de
`run_task`; no lo eludas ni lo relajes para que un comando funcione. La sección
`constraints` sigue siendo solo declarativa.

## Límites de la auditoría

Las revisiones de código deben reportar tanto defectos funcionales como riesgos locales:
inyección de comandos, fuga de credenciales, permisos demasiado amplios, procesos huérfanos,
reglas de firewall no restauradas y resultados inseguros. Estos controles mejoran la
fiabilidad en HTB y no deben eliminarse con el argumento de que el entorno es un laboratorio.

