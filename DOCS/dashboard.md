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

### Orden y búsqueda

- **Clientes como carpetas**, en el menú lateral y en la página principal. Los proyectos
  cuyo cliente se escribe igual, sin contar mayúsculas ni acentos, van juntos. «Cambiar
  nombre del cliente» lo cambia en todos sus proyectos y sirve para juntar dos carpetas.
- La página principal filtra por estado (en marcha, alcance por revisar, archivados),
  ordena y busca. **Búsqueda rápida** (Ctrl+K) llega a cualquier proyecto y, dentro de
  uno, a sus herramientas, resultados y hallazgos.
- **Archivar** saca un proyecto de la lista. No borra nada y se puede deshacer.
- **Resultados** agrupa las ejecuciones por fase, herramienta o día.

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

Para archivar un cliente, guarda esa carpeta junto con los `processes/*.json` de
sus tareas. Las tareas importadas conservan sus logs en la ubicación original.

## Seguridad

- Escucha solo en 127.0.0.1. No lo publiques con un proxy ni un túnel: quien entra
  puede lanzar herramientas desde tu máquina.
- El token se cambia por una cookie HttpOnly y SameSite=Strict. Se comprueban Host y
  Origin, y los cambios exigen JSON y una cabecera propia.
- La interfaz nunca interpreta como HTML la salida de las herramientas, y la CSP
  bloquea scripts externos. El informe no contiene scripts.
- Lanza mediante `services` y `run_task`: misma validación, alcance y redacción que la CLI.
