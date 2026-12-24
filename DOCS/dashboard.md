# Panel local, proyectos e informe

El panel es para un solo operador, en su propia máquina. Cada proyecto reúne el
alcance, las ejecuciones, los hallazgos y el informe de un cliente.

## Abrirlo

En Kali solo hace falta PyYAML (`sudo apt install python3-yaml`):

```bash
export NETSPION_RESULTS_DIR="$HOME/netspion"
python3 -m dashboard
```

Abre la dirección que aparece en la terminal; incluye un token nuevo en cada inicio.
Con WSL funciona también desde el navegador de Windows. `--port` cambia el puerto.
Define siempre `NETSPION_RESULTS_DIR` en una carpeta permanente: el valor por
defecto está en `/tmp` y puede borrarse al reiniciar.

Al cerrar el panel, las tareas en curso siguen; las verás al volver a abrirlo.
Algunas pruebas de Nmap (SYN, UDP, sistema operativo) necesitan privilegios.

## Flujo de trabajo

1. **Nuevo proyecto**: cliente y nombre, que será el título del informe.
2. **Proyecto y alcance**: objetivos y fecha límite autorizados. Sin alcance vigente
   no arranca ninguna herramienta que alcance un objetivo.
3. **Pruebas**: lanza herramientas y sigue su estado. «Ver / añadir» muestra la
   salida, permite elegir las líneas que prueban algo, comentarlas y ocultar textos.
4. **Hallazgos**: severidad o CVSS v3.1, impacto, recomendación y evidencias enlazadas.
5. **Informe**: orden de las evidencias, textos y lista de lo que falta. «Abrir
   informe» e imprimir como PDF en A4 genera el documento final.

«Importar anteriores» añade tareas lanzadas sin proyecto. El panel ofrece las
categorías de `services/`; el resto se usa desde la CLI con el proyecto activo:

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
