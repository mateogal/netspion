# Auditoría y refactor — estado de trabajo

Fecha: 2026-12-16. Uso previsto: Kali Linux, formación/CTF y laboratorios HTB
expresamente autorizados. La revisión incluyó todos los módulos Python, el portal
PHP/configuración y los consumidores de procesos, credenciales, rutas y reportes.
No se ejecutaron escáneres, exploits, AP ni mutaciones reales de firewall.

## Cambios aplicados

| Área | Corrección y evidencia automatizada |
| --- | --- |
| Rutas de categorías | results_dir Path; resultsPath conserva separador legacy; tests de todos los constructores |
| Tareas persistentes | JSON canónico en processes y claves task_id; pruebas de reinicio y PID reutilizado |
| Terminales | IPC privado y PID real, no launcher del emulador; pruebas Linux con emulador desacoplado simulado |
| Secretos | Redactor compartido antes del logger; pruebas con passwords, cookies, hashes y credenciales embebidas |
| Almacenamiento | Propietario, enlaces, contención, 0700/0600 y reemplazo atómico; pruebas POSIX |
| Reporting | Registro canónico, salida opt-in y acotada, validación de rutas, escaping y CSV seguro |
| Web/OSINT | Imports, HTTPX con input real, Gitleaks alcanzable y Nuclei con ruta expandida |
| AD | wordlist inicializada, flags/credenciales corregidos, getpass, certificados PFX y hashes normalizados |
| SQLMap/MSF | argv gestionado, dump plano, CVE estrictos/lotes y dependencias opcionales lazy |
| Servidores | HTTP Python 3 con bind/puerto/share explícito; SMB crea share y respeta bind |
| Explotación | Validación de recursos, puertos/formatos y mensajes de programación asíncrona |
| Post-explotación | Diagnóstico local explícito, descargas temporales verificadas, sin carrera chmod |
| Wi-Fi | Validación, confirmación, journal por sesión, rollback exacto y recuperación simulada |
| Portal | POST, proc_open(argv), temporales privados, señal sin clave, PID/socket por sesión y sin killall |

La suite usa Python inocuo y dobles de herramientas/red. Se ejecuta tanto en
Windows (desarrollo) como en Kali WSL para comprobar permisos y grupos de procesos.
Verificación del árbol el 2026-12-16: **157 tests aprobados en Kali WSL**, incluyendo
cancelación de descendientes que ignoran TERM, cierre de terminal, persistencia tras
salir la CLI, límites de logs y journals concurrentes. Windows ejecuta la misma
suite con 16 casos específicos de Linux omitidos. Compilación Python y revisión de
whitespace pasan. Se usó cmd2 2.7.0; Kali Python 3.13.7 y Windows Python 3.14.
La ejecución en Kali utilizó las dependencias Python puras aisladas de .venv mediante
sys.path: el Kali inspeccionado no tenía pip/venv ni readline funcional, por lo que
no se afirma prueba interactiva de completado de comandos.

Reproduce la verificación en un entorno con dependencias instaladas:

```bash
python -m unittest discover -s tests -v
python -m compileall -q main.py utils ActiveDirectory Evasion Exploitation InformationGathering Osint Passwords PostExploitation Reporting WebHacking Wifi tests
```

## Gates que no deben confundirse con tests pasados

- xterm 412 real fue comprobado en WSLg mediante validate_terminal_runtime.py:
  stdin TTY, PID real, stdout/stderr, exit code y cancelación aprobados. Otros
  emuladores y herramientas que necesitan stdout PTY siguen pendientes.
- Hostapd/dnsmasq/iptables reales con adaptadores dedicados: los tests de rollback
  son simulados, no evidencia de compatibilidad con cualquier hardware/backend.
  Inventario read-only de /sys/class/net en el Kali disponible: cero interfaces
  con soporte wireless; no se inició AP ni se cambiaron interfaces/firewall.
- PHP 8.4.28 y lighttpd 1.4.85: lint y parser aprobados mediante runtimes extraídos
  en .tools/validation sin instalar paquetes del sistema. Las peticiones GET y POST
  inválidas fueron rechazadas sin crear temporales ni invocar cowpatty. Repetible con
  tests/validate_portal_runtime.py y rutas explícitas a php, php-cgi, lighttpd y módulos.
  El runtime PHP mostró aviso de versión de la libpcre2 del Kali anfitrión; no se
  presenta este entorno aislado como instalación de producción. HTTP/FastCGI/cowpatty
  reales y la verificación de claves quedan como gate operativo pendiente.
- Compatibilidad de flags con cada versión instalada de los binarios externos.
- Los logs Linux tienen límite por archivo; no existe cuota global del árbol y los
  archivos nativos de terceros requieren vigilancia de espacio. Windows de desarrollo
  conserva logs directos sin límite del worker.
- Algunos settables legacy contienen hashes/cookies visibles en la CLI. El redactor
  protege metadata/log de aplicación, no la pantalla ni todo output de terceros.
- El alcance se aplica en runtime desde el 2026-12-24 (utils/scope.py). Un test recorre
  los comandos de los adaptadores con objetivos dentro y fuera de alcance. Sus límites
  están en security.md.
- Corregido el 2026-12-28: crowbar recibía "IP/puerto" en -s y lo leía como un rango CIDR,
  que el alcance bloqueaba. Ahora recibe una sola IP como "IP/32" y el puerto en -p. El
  ataque por clave SSH usa su nombre correcto, sshkey. Comprobado contra el código de
  crowbar, no contra un servicio real.

## Herramienta de auditoría externa

El escaneo Codex Security iniciado en la conversación anterior no pudo sellarse:
faltaba scan-manifest.json en su directorio interno. No se reintentó la finalización
ni se presenta ese escaneo como completado. Los cambios y pruebas de este documento
son verificaciones locales del repositorio, independientes de ese fallo del plugin.
