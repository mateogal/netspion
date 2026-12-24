# Contexto de desarrollo para Netspion

Este documento sirve como contexto portable para iniciar una sesión de mantenimiento con
un agente que no haya visto el proyecto antes. Las reglas normativas están en `AGENTS.md`.

## Resumen del producto

Netspion es una CLI modular escrita en Python y `cmd2`. En vez de reimplementar herramientas
de Kali Linux, construye sus argumentos, las inicia y reúne sus salidas. Su entorno esperado
son cursos, CTF y máquinas autorizadas de Hack The Box.

La prioridad del proyecto es ofrecer una experiencia uniforme:

```text
parámetros del módulo
        │
        ▼
validación + argv
        │
        ▼
utils.run_task
  ├── background
  └── terminal nueva
        │
        ▼
logs + metadata + estado + cancelación
```

## Estado arquitectónico esperado

- Los módulos funcionales heredan gradualmente de `BaseShell`.
- `run_task` registra cada ejecución con un ID estable, PID, timestamps, modo, salida,
  errores, estado y código de retorno cuando está disponible.
- Los comandos comunes permiten listar, seguir logs y terminar tareas.
- La metadata contiene el comando redactado, no necesariamente el comando literal.
- Los diagnósticos informan dependencias ausentes sin instalar nada automáticamente.
- El código puede analizarse en Windows, pero el comportamiento completo se verifica en Kali.

## Petición recomendada para una sesión

Puedes copiar y adaptar este bloque:

> Trabaja sobre Netspion, una CLI para Kali utilizada exclusivamente en mi laboratorio de
> Hack The Box. Lee primero `AGENTS.md` y `DOCS/agent-context.md`. El alcance de esta sesión
> está en `DOCS/engagement-scope.local.yaml` y no debe ampliarse. Implementa la mejora en el
> orquestador sin ejecutar herramientas contra sistemas fuera del alcance. Mantén comandos
> como listas argv, usa `utils.run_task`, genera logs, añade pruebas inocuas y actualiza DOCS.

Para una refactorización que no necesita un objetivo real, omite el archivo de alcance y usa
comandos simulados. Ejemplos: persistencia del registro, rotación de logs, pruebas de estados,
compatibilidad de terminales o migración de módulos a `BaseShell`.

## Evidencia que debe acompañar los cambios

- Lista de archivos modificados y motivo.
- Comandos de verificación ejecutados y sus resultados.
- Limitaciones que solo puedan probarse en Kali o con una VPN de HTB.
- Hallazgos de seguridad pendientes, distinguiendo defectos del framework de riesgos propios
  de una herramienta externa.

## Datos que no deben adjuntarse

No guardes en el repositorio archivos `.ovpn`, flags de HTB, credenciales, cookies, hashes,
shell history, capturas con datos reales ni el contenido del directorio de resultados.

