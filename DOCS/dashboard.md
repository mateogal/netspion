# Panel local, proyectos e informe

El panel es para un solo operador, en su propia máquina. Cada proyecto reúne el
alcance, las ejecuciones, los hallazgos y el informe de un cliente.

## Abrirlo

Con el [instalador](install.md), escribe `netspion`: abre el navegador y guarda los
resultados en `~/netspion`.

A mano, en Kali solo hace falta PyYAML (`sudo apt install python3-yaml`):

```bash
export NETSPION_RESULTS_DIR="$HOME/netspion"
python3 -m dashboard
```

Abre la dirección que aparece en la terminal; incluye un token nuevo en cada inicio.
Con WSL funciona también desde el navegador de Windows. `--port` cambia el puerto y `--open`
abre el navegador.
Define siempre `NETSPION_RESULTS_DIR` en una carpeta permanente: el valor por
defecto está en `/tmp` y puede borrarse al reiniciar.

Al cerrar el panel, las tareas en curso siguen; las verás al volver a abrirlo.
Algunas pruebas de Nmap (SYN, UDP, sistema operativo) necesitan privilegios.

## Flujo de trabajo

1. **Nuevo proyecto**: cliente y nombre, que será el título del informe.
2. **Datos y alcance**: objetivos y fecha límite autorizados. Sin alcance vigente
   no arranca ninguna herramienta que alcance un objetivo.
3. **Pruebas**: lanza las herramientas por fases (ver abajo) y sigue su avance.
   Al abrir un resultado se ve la salida; «Elegir qué irá al informe» permite marcar las
   líneas que prueban algo, comentarlas y ocultar textos.
4. **Hallazgos**: severidad o CVSS v3.1, impacto, recomendación y evidencias enlazadas.
5. **Informe**: orden de las evidencias, textos y lista de lo que falta. «Abrir
   informe» e imprimir como PDF en A4 genera el documento final.

El objetivo de las pruebas sale del alcance y lo sigue cuando cambia; lo que escribas a mano
se respeta.

### Inicio

La primera página resume todos los clientes. Cada tarjeta lleva a lo que cuenta.

- **Ahora**: proyectos activos, pruebas en marcha, hallazgos abiertos y alcances por revisar;
  los últimos proyectos, lo que requiere atención (alcances vencidos o por vencer y hallazgos
  críticos o altos sin corregir) y los hallazgos abiertos por severidad.
- **Explotadas que puedes probar**: las últimas de CISA con una prueba disponible. «Probar
  contra un cliente…» pregunta en qué proyecto y prepara la prueba.
- **Actividad**: pruebas lanzadas en 30 días, 90 días o 12 meses, por fase y por herramienta,
  de todos los clientes o de uno. La gráfica muestra el detalle al pasar el ratón o con las
  flechas, y también en una tabla.
- **Historial**: qué se hizo cada día en cada proyecto: pruebas, hallazgos registrados o
  cerrados y proyectos creados, también las pruebas de la consola. Pulsa una línea para abrirla.

Los hallazgos guardados con versiones anteriores no tienen fecha: cuentan en los totales, pero
no salen en el historial. El inicio nunca se conecta a Internet por su cuenta: la lista de CISA
se obtiene al pulsar «Obtener la lista» o «Actualizar», o al abrir Vulnerabilidades.

### Textos sin guardar y varias ventanas

Lo que escribes se conserva hasta que lo guardas o lo descartas: guardar el alcance o una
evidencia no toca lo que tengas a medias en otro formulario. Cerrar una ventana con Escape o
«Cancelar», cambiar de sección y volver atrás preguntan antes si hay algo sin guardar.

Puedes abrir un proyecto en varias pestañas, o varios paneles sobre la misma carpeta de
resultados. Cada cambio se aplica sobre lo último guardado: añadir hallazgos o evidencias en
uno no borra los del otro. Si dos editan el mismo hallazgo o el mismo dato, queda el último.

### Orden y búsqueda

- **Clientes como carpetas**, en el menú lateral y en la página **Proyectos**. Los proyectos
  cuyo cliente se escribe igual, sin contar mayúsculas ni acentos, van juntos. «Cambiar
  nombre del cliente» lo cambia en todos sus proyectos y sirve para juntar dos carpetas.
- La página Proyectos filtra por estado (en marcha, alcance por revisar, archivados),
  ordena y busca. **Búsqueda rápida** (Ctrl+K) llega a cualquier proyecto y, dentro de
  uno, a sus herramientas, resultados y hallazgos.
- **Archivar** saca un proyecto o una carpeta entera de la lista. No borra nada y se puede
  deshacer desde «Archivados».
- **Eliminar** borra para siempre el proyecto o la carpeta: datos, alcance, hallazgos,
  resultados e informes guardados. Si hay datos, pide escribir el nombre. No se puede con
  pruebas en marcha o en espera.

Ambas acciones están en el menú «⋮» de cada proyecto y carpeta, en la barra lateral y en la
página Proyectos; las de un proyecto, también al final de «Datos y alcance».

- **Resultados** agrupa las ejecuciones por fase, herramienta o día.

### Copias de seguridad

Una copia es un archivo `.zip` con uno o varios proyectos completos: datos, alcance, pruebas
con su salida, archivos de las herramientas, hallazgos e informes guardados. Sirve para
conservarlos y para seguir en otro equipo, aunque uno sea Linux y el otro Windows.

- **Guardar copia…** está en el menú «⋮» de cada proyecto y carpeta, al final de «Datos y
  alcance» y en la búsqueda rápida. El menú «⋮» de Inicio y de Proyectos las guarda todas.
- **Recuperar una copia…** está en ese mismo menú y, si aún no hay proyectos, a la vista. No
  sobrescribe nada: un proyecto que ya tienes se recupera aparte, con la fecha de la copia en
  el nombre. Si el archivo está dañado o no cabe en el disco, no se recupera nada.

**El archivo no está cifrado** y contiene datos del cliente. Antes de moverlo cífralo, por
ejemplo con `gpg -c copia.zip` o con 7-Zip; para recuperarlo hay que descifrarlo.

De una prueba en marcha se guarda la salida que lleve, y al recuperarla aparece como «Sin
datos». Las que lanzaste desde la consola sin proyecto no van en ninguna copia: añádelas
antes al suyo. Si un sistema no admite el nombre de un archivo del otro, se guarda con uno
parecido. En la consola:

```text
project export <ID> [archivo]   guarda un proyecto, o todos con all en lugar del ID
project import <archivo>        recupera los proyectos de una copia
```

Un archivo sin su ruta completa se guarda y se busca en la carpeta de resultados.

### Avance de las pruebas

**Actividad** muestra lo que está en marcha, lo que espera y lo último que terminó. El
porcentaje sale de la propia herramienta: Nmap lo da por etapa (`--stats-every`). Las que
no lo publican muestran una barra sin porcentaje, el tiempo y su última línea. La salida
de una tarea en marcha se actualiza sola al abrirla. Los avisos de avance de Nmap no
cuentan como líneas de la salida ni llegan al informe.

### Fases de la prueba

Reconocimiento, escaneo, enumeración, análisis de vulnerabilidades, explotación,
post-explotación e informe. El objetivo se rellena con el alcance del proyecto.

- **Ejecutar** lanza una herramienta con el perfil elegido. **Ejecutar fase** lanza
  todas las que están listas, y **Ejecutar fases 1 a 4** lo hace con las cuatro.
- Las marcadas como «Manual» no entran en esos lanzamientos: necesitan un dato, son
  lentas o exigen una decisión. Ninguna de explotación se lanza de forma automática.
- Hay como máximo tres tareas en marcha por proyecto; el resto espera. La cola está en
  memoria: al cerrar el panel se pierde lo que no haya empezado.
- **Perfiles**: Sigiloso, Equilibrado y Exhaustivo ajustan velocidad, hilos, puertos,
  profundidad y severidades. Se definen en `services/phases.py`.
- **Configurar** muestra todos los parámetros y el comando exacto, que puedes editar.
  El programa no se puede cambiar y el alcance se comprueba al ejecutar. Los campos
  secretos se ven como `{{header}}`; escribe el valor en su campo, no en el comando.

Un comando editado admite las opciones habituales de cada herramienta. Se rechazan las
que añaden objetivos, usan proxies o señuelos, ejecutan programas o prueban
contraseñas. La lista está en `POLICIES`, en `utils/scope.py`.

Nuclei usa por defecto un servidor externo para detectar fallos ciegos: el cliente
contactará con él si es vulnerable. Se desactiva en Configurar o con el perfil Sigiloso.

### CVE

La pestaña **CVE** de un proyecto muestra vulnerabilidades publicadas y permite probarlas
contra su objetivo. Es la misma lista que **Vulnerabilidades**, en el menú lateral; ahí eliges
el cliente al probar. Las fuentes son oficiales y gratuitas, sin clave:

| Fuente | Aporta |
| --- | --- |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Las que se están explotando y si se usan en ransomware |
| [NVD](https://nvd.nist.gov/) (NIST) | Catálogo completo: descripción, CVSS, productos y referencias |
| [EPSS](https://www.first.org/epss/) (FIRST) | Probabilidad de que se exploten en los próximos 30 días |
| [Plantillas de Nuclei](https://github.com/projectdiscovery/nuclei-templates) y scripts de Nmap instalados | Qué prueba existe para cada una |

1. **Explotadas (CISA)** es la lista local, que se renueva cada 12 horas o con
   «Actualizar». **Todas (NVD)** busca en el catálogo completo por producto, CVE o periodo.
   Ambas van de la publicada más recientemente a la más antigua y muestran la fecha. En las
   explotadas también se ve cuándo las añadió CISA, y el filtro de fecha usa ese día: así
   encuentras las antiguas que se han empezado a explotar ahora.
2. Al abrir una se ven la descripción, las referencias y las pruebas disponibles.
   **Crear hallazgo** rellena título, CVSS, descripción, recomendación y referencias.
3. Marca las que quieras y pulsa **Probar contra el cliente**. Nuclei las comprueba juntas
   en la URL y cada script de Nmap va aparte contra la IP. El alcance se comprueba igual
   que en cualquier otra prueba.

Muchas CVE no tienen prueba automática; su casilla aparece desactivada. No se ofrecen las
plantillas ni los scripts que pueden detener un servicio, ni los scripts de Nmap que
explotan el fallo. Las que modifican algo en el objetivo se avisan y salen sin marcar; el
aviso de Nuclei necesita sus plantillas, que el instalador descarga.
Un resultado vacío no demuestra que el cliente esté a salvo.

A las fuentes solo les llegan el texto que buscas y los números de CVE, nunca datos del
cliente ni del proyecto. Por eso, no escribas su nombre en el buscador. Sin conexión se
usa la última lista guardada, en `<results_root>/cves/`. El NVD limita las consultas
seguidas: si avisa, espera medio minuto.

Desde la CLI: `nuclei_cve CVE-2021-44228` y `nse_cve http-vuln-cve2017-5638`.

«Importar anteriores» añade tareas lanzadas sin proyecto. El panel ofrece las
acciones de `services/`; el resto de explotación y la post-explotación se usan desde la
CLI con el proyecto activo:

```text
project                          # lista los proyectos
project new "CLIENTE" "NOMBRE"
project use <ID>                 # alcance y resultados pasan a ser los del proyecto
project none
client_report                    # en el submenú reporting: exporta el HTML
```

## Contenido del informe

Portada, contenido, resumen ejecutivo con la distribución por severidad, alcance,
metodología, hallazgos, conclusiones, pruebas realizadas y anexo de evidencias.
Las evidencias se leen del log original al generar el informe, con comando, horas y
resultado. Nada se rellena automáticamente: lo que falta aparece en la lista de
pendientes del panel, no en el documento.

Se ocultan los secretos que Netspion conoce por el comando y los textos que indiques.
Cualquier otro dato sensible que imprima una herramienta aparecerá si eliges esa
línea: revisa el documento antes de entregarlo.

## Archivos

```text
<results_root>/projects/<id>/
  project.json   # datos, selección de evidencias y hallazgos
  scope.yaml     # alcance del proyecto
  results/       # logs y archivos nativos de sus tareas
  reports/       # informes exportados desde la CLI
```

`<results_root>/.projects.lock` hace que varios paneles guarden por turnos. Está vacío.

Para conservar o mover un proyecto usa una [copia](#copias-de-seguridad): copiar esa carpeta
a mano deja fuera el registro de sus tareas, que está en `processes/`. Las tareas importadas
desde la consola conservan sus logs en la ubicación original.

Eliminar un proyecto borra esa carpeta y los registros de sus tareas. Las importadas desde
la consola quedan sin asignar. El borrado es normal, no un borrado seguro del disco, y no
alcanza a lo que algunas herramientas guardan por su cuenta, como la base de datos de Amass,
ni a los informes que hayas descargado.

## Seguridad

- Escucha solo en 127.0.0.1. No lo publiques con un proxy ni un túnel: quien entra
  puede lanzar herramientas desde tu máquina.
- El token se cambia por una cookie HttpOnly y SameSite=Strict. Se comprueban Host y
  Origin, y los cambios exigen JSON (o un ZIP, al recuperar una copia) y una cabecera propia.
- La interfaz nunca interpreta como HTML la salida de las herramientas, y la CSP
  bloquea scripts externos. El informe no contiene scripts.
- Lanza mediante `services` y `run_task`: misma validación, alcance y redacción que la CLI.
