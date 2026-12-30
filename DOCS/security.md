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

Las copias de proyectos son ZIP sin cifrar. La consola las crea 0600; las del panel quedan
en las descargas del navegador, con los permisos que este ponga. Una copia puede venir de
otra persona, así que al recuperarla no se confía en ella: los datos pasan las mismas
comprobaciones que lo escrito en el panel, los archivos solo pueden quedar en la carpeta del
proyecto nuevo, sus tareas no tienen PID al que enviar señales y, ante cualquier error, no
queda nada. El alcance también viene de la copia: revísalo antes de lanzar pruebas.

En Windows los bits POSIX no representan ACL completas: el control efectivo
depende del usuario y de las ACL del directorio. Windows es plataforma de
desarrollo; las comprobaciones de permisos operativos se validan en Linux.

Las herramientas externas pueden crear sus propios archivos con otros permisos.
No asumas que chmod del wrapper protege todo lo que escriben fuera de la categoría.
La raíz privada es el perímetro principal; no la compartas ni la hagas world-writable.

## Red y privilegios

- La pestaña CVE consulta por HTTPS a cisa.gov, nvd.nist.gov, first.org y
  raw.githubusercontent.com. Envía solo el texto buscado y números de CVE; lo recibido se
  trata como texto no fiable, con límite de tamaño y sin seguir redirecciones a otro sitio.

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

## Alcance autorizado

`utils/scope.py` comprueba el argv definitivo dentro de `run_task`, antes de crear
el proceso, por lo que cubre la CLI, SQLMap y cualquier interfaz futura. El archivo
es `DOCS/engagement-scope.local.yaml` (ignorado por Git) o el que indique
`NETSPION_SCOPE_FILE`. Se relee en cada lanzamiento; `scope` muestra su estado.

- Un proyecto de cliente usa su propio archivo, projects/<id>/scope.yaml, en lugar del
  global.
- Falla cerrado: sin archivo, inválido, caducado o con claves de red desconocidas,
  no arranca ninguna herramienta que alcance un objetivo. Las locales sí.
- Una IP con prefijo cuenta como toda su red: 10.10.10.10/24 exige autorizar el /24.
  Los rangos con guion y las listas se rechazan; usa CIDR.
- Los nombres no se resuelven: deben figurar en allowed_domains.
- Se revisan los archivos de objetivos (httpx-toolkit -l, relay) y las cabeceras Host de
  las peticiones crudas (ffuf, sqlmap).
- Las opciones no contempladas se rechazan, porque podrían añadir otro objetivo.
  Una herramienta desconocida necesita al menos una URL o IP reconocible.
- Los comandos editados en el panel pasan por la misma comprobación y conservan el
  programa de la acción. No hay shell: `;`, `|` o `$( )` son texto literal.
- Responder solo se permite en vpn_interface; aireplay-ng y reaver, solo contra
  allowed_bssids.

Límites: evita errores del operador, no es un sandbox. No controla lo que ocurre
después de arrancar (redirecciones, crawling, consolas de Metasploit o SQL),
las herramientas lanzadas fuera de Netspion, el AP propio ni los accesos web del
navegador. Tampoco aplica la sección constraints. Autorizar un objetivo en el
archivo no sustituye al permiso escrito de su propietario.

## Origen de las herramientas instaladas

`install_tools.py` no usa root y escribe solo en la carpeta de Netspion. De los programas
publicados en GitHub comprueba el SHA-256 que publica el proyecto, o uno fijado en el código
si no publica ninguno; si no coincide, no instala nada. Esa suma detecta una descarga
alterada o incompleta, no una cuenta de GitHub comprometida. Los paquetes de PyPI, RubyGems y
CPAN y los repositorios git dependen de HTTPS y de sus autores. La clave de Metasploit se
compara con su huella antes de añadir su repositorio.

BloodHound fuera de Kali publica solo `127.0.0.1:8080`; sus bases de datos no son accesibles
desde la red y sus claves son aleatorias, en `bloodhound.env` con permisos `600`.
