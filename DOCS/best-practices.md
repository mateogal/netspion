# Buenas prácticas de desarrollo

## Adaptadores y núcleo

1. Hereda BaseShell; registra settables y ayuda, no dupliques supervisión.
2. Construye una lista argv plana. No uses shell=True, eval, os.system ni pipelines
   interpolados. Un argumento con espacios sigue siendo un elemento.
3. Usa self.run(argv) para tareas largas; devuelve ProcessRecord o None ante fallo.
   No anuncies éxito solo porque una tarea fue programada.
4. save_path indica logs, cwd indica directorio de trabajo. No los confundas.
5. Usa normalCapture solo para operaciones cortas que deban finalizar antes del
   siguiente paso, con timeout y comprobación de returncode.
6. Valida dominio/IP, puerto, MAC, interfaz, límites numéricos, archivos y tokens
   de lenguajes de configuración. check_vars solo comprueba presencia.
7. Usa results_dir / safe_filename(valor) para resultados. resultsPath existe
   únicamente como compatibilidad de adaptadores que concatenan strings.
8. Nunca registres argv crudo: usa run_task.format_command. Añade tests para cada
   nuevo flag de secreto. No pases secretos por scripts temporales.
9. Acciones privilegiadas deben validar/confirmar, registrar antes de mutar y tener
   undo idempotente. La restauración no debe afectar reglas o procesos ajenos.
10. No instales paquetes al importar, no asumas que existen binarios Kali en CI,
    y carga dependencias opcionales dentro de la operación que las necesita.
11. Una herramienta u opción nueva necesita su entrada en utils/scope.py: qué
    argumentos son objetivos y cuáles no. Sin ella el lanzamiento se bloquea, y
    tests/test_scope.py lo detecta.
12. Cambia un proyecto solo con las funciones de utils/projects.py, que guardan por turnos
    entre programas. Una operación nueva cambia un elemento; no recibe la lista entera, que
    puede estar desfasada en la ventana que la envía.

## Pruebas

Usa unittest y mocks para construir comandos. Las pruebas de lifecycle pueden
ejecutar sys.executable -c con salida inocua y sleep corto; nunca scanners/exploits.
Para trabajar solo en el núcleo y la CLI, instala requirements-dev.txt.

**Las pruebas se ejecutan en tu equipo, antes de publicar.** GitHub solo comprueba en cada
cambio de código, en segundos, que todo compila e importa con Python 3.10, la versión mínima.

```bash
git add -A
python tests/check.py                      # toda la suite, sobre una copia limpia de lo añadido
python tests/check.py --wsl kali-linux     # en Windows: a la vez también en Kali
python -m unittest tests.test_backup       # solo un archivo, mientras trabajas
```

La suite cubre todos los constructores de shells, argv seleccionados, credenciales,
metadata canónica, PID reutilizado, cancelación, terminal IPC, archivos privados,
reportes, descargas verificadas y rollback con red simulada.
Las pruebas Linux específicas no se sustituyen por resultados Windows omitidos.

tests/test_interface.py usa el panel como una persona: abre la página en el Chrome, Chromium
o Edge instalado, sin ventana y con un perfil temporal, y ejecuta en ella tests/interface.js.
Un fallo de la interfaz se corrige junto con su comprobación ahí. Sin navegador la prueba se
omite, salvo en GitHub, donde falla.

Para añadir comandos nuevos, incluye casos de error, parámetros vacíos y
secretos ficticios que jamás deban aparecer en metadata/log de aplicación.

## Revisión y documentación

- Revisa git status antes de editar; preserva trabajo ajeno.
- Localiza todos los consumidores con rg y actualiza el núcleo y sus adaptadores.
- Revisa el diff completo, importaciones, tests y documentación observable.
- Separa hechos comprobados, inferencias y gates manuales. No anuncies compatibilidad
  con una versión de herramienta o emulador que no se probó.
- No incluyas resultados, capturas, credenciales o scope real en Git.
- Ver audit.md para estado de correcciones y validaciones pendientes.
- Los archivos de código nuevos empiezan con las dos líneas de licencia que llevan los
  demás; una prueba lo comprueba. El material de terceros se declara en NOTICE.md.
