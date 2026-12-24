# Seguridad operativa del laboratorio

Estos controles protegen la máquina del analista y la fiabilidad del laboratorio;
no eliminan las capacidades legítimas de enumeración, explotación o post-explotación.

## Credenciales y resultados

- Metadata, consola de registro de tareas y netspion.log usan redact_command /
  format_command. Se cubren passwords, hashes, cookies, cuerpos de petición,
  cabeceras, tokens, userinfo de URL y credenciales Impacket/SMB comunes.
- La redacción es una defensa por formatos conocidos, no una garantía universal.
  Al añadir flags sensibles, amplía el redactor y sus pruebas.
- stdout/stderr y resultados nativos son salida cruda de terceros: pueden revelar
  claves/hashcat/secretsdump u otros datos sensibles. No se exportan a reportes
  por defecto. No subas resultados de laboratorio ni credenciales al repositorio.
- Evita secretos en settables/historial. Las contraseñas nuevas se piden mediante
  getpass. Algunos settables legacy (por ejemplo hash, cookies) aún son visibles;
  no compartas la consola o sus capturas.
- NETSPION_MSF_DB_PASSWORD se lee del entorno del proceso. Un .env ignorado NO
  se carga automáticamente: expórtalo desde tu launcher si lo necesitas.

## Procesos y shell

Los builders usan argv sin shell=True ni os.system. El terminal worker recibe
argv por socket Unix privado, no un script interpolado. El modo legacy custom
command acepta argv con shlex.split: pipes/redirecciones no tienen significado
de shell. No incluyas explícitamente intérpretes para ejecutar entrada no confiable.

Solo se detienen tareas registradas. En Linux el marcador de /proc desambigua
reutilización de PID; sin marcador o handle vivo no se confía en un PID restaurado.
No uses killall/pkill para terminar un laboratorio.

## Almacenamiento

Raíz y carpetas de tareas: 0700 en POSIX. Logs y metadata: 0600.
Se rechazan rutas fuera de raíz y symlinks/junctions en las fronteras de almacenamiento;
se comprueba propietario antes de usar un directorio o archivo de escritura.
Las escrituras atómicas emplean temporales únicos, privados y fsync.

En Windows los bits POSIX no representan ACL completas: el control efectivo
depende del usuario y de las ACL del directorio. Windows es plataforma de
desarrollo; las comprobaciones de permisos operativos se validan en Linux.

Las herramientas externas pueden crear sus propios archivos con otros permisos.
No asumas que chmod del wrapper protege todo lo que escriben fuera de la categoría.
La raíz privada es el perímetro principal; no la compartas ni la hagas world-writable.

## Red y privilegios

El AP pide confirmación y guarda un journal ANTES de las mutaciones. Limita reglas
a interfaces/subred de laboratorio y borra solo sus reglas. stop_rogue_ap y
restore_network permiten recuperar estado; consulta wifi-sessions.md.
Un crash/SIGKILL no garantiza limpieza instantánea: revisa journals pendientes al volver.

El portal verifica únicamente claves desechables de laboratorio, mediante POST,
proc_open(argv) y un temporal 0600 que se elimina. No conserva intentos ni claves
acertadas, no hace tail de secretos y no mata daemons globales. Publica solo una
señal booleana de éxito. Se vincula a la dirección AP 192.168.2.1 y usa PID/socket
por sesión. Requiere PHP >=7.4, php-cgi, cowpatty y lighttpd.
El transporte sigue siendo HTTP: POST NO cifra la clave. No uses credenciales
reales/reutilizables; utiliza una VM y red aisladas. No se afirma aislamiento de
privilegios del servidor: hereda la cuenta operativa. El lint PHP 8.4 y parser de
lighttpd 1.4 pasaron con runtimes aislados; los tests rechazan requests inválidas
antes de proc_open. El flujo HTTP/FastCGI/cowpatty real y hardware siguen siendo
gates manuales, no pruebas operativas ya pasadas.

## Supply chain y disponibilidad

Las descargas requieren SHA-256 conocido por otra vía de confianza. HTTPS solo no
fija la identidad de un latest. No ejecutes un artefacto con digest desconocido.
La cuota de descarga es 256 MiB. Las lecturas de cola/reportes están acotadas.
En Linux cada stdout/stderr se limita a 64 MiB por defecto, más un marcador de
truncación. NETSPION_LOG_LIMIT_BYTES permite elegir un límite positivo antes de
lanzar; el worker sigue drenando el pipe para no bloquear al proceso. El visor
terminal continúa mostrando la salida aunque el archivo alcance el límite.
Windows de desarrollo conserva logs directos sin esa cuota. No hay cuota global
del árbol ni de archivos nativos de herramientas: vigila espacio libre y archiva
resultados únicamente cuando las tareas no estén activas.

El ejemplo de alcance HTB es documentación, no enforcement runtime. Nunca amplíes
objetivos ni uses la presencia de una herramienta como autorización del objetivo.
