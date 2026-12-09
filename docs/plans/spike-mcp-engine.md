# Spike: Drystone como servidor MCP + mod de Claude Code

> Rama: `spike/mcp-engine`, creada desde `main` (`2e7ae01`, 3.420 tests en verde).
> Estado (2026-11-26): **implementado y evaluado; decisión «Seguir»** (sección 9). Tickets en `.scratch/spike-mcp/issues/`.

## 1. Pregunta que debe responder

¿Puede Drystone dejar de construir su propio chat y su propio agente, y quedarse solo con el motor de auditoría, usando Claude Code como arnés?

- **Drystone** pone el motor y las reglas: proyecto, foto, hechos, guion, bitácora, cierre de fase, citas, enmascarado.
- **El arnés** pone el chat, el bucle del agente, el modelo y la interfaz.

El spike termina con una nota de decisión (sección 9), no con código para `main`.

## 2. Por qué ahora: lo que muestra el código actual

- El backend del agente ya es Claude Code: `ClaudeCodeBackend` (`drystone/ai/backends.py`) invoca el CLI `claude` como completado de texto.
- Encima de ese texto, Drystone reconstruye un sistema de herramientas propio. `drystone/ai/agent_protocol.py` extrae "action fences" de la respuesta. `drystone/ai/agent.py` (2.728 líneas) gestiona turnos, historial con presupuesto, resúmenes, marcadores de comandos pendientes, propuestas y su aceptación.
- Es decir: se usa un agente con herramientas nativas como si fuera un modelo de texto, y se vuelve a implementar el uso de herramientas a mano.
- El chat y la pantalla suman unas 12.000 líneas (`ai/` 4.650, `tui/` 7.447). El motor que no tiene equivalente en ningún arnés suma unas 16.000 (`facts/`, `collect/`, `phases/`, `logbook/`, `project/`, `privacy/`, `audit/`, `live/`).

## 3. Arquitectura objetivo

```
Claude Code (arnés: chat, agente, modelo, permisos)
 ├── mod "drystone-audit"   interfaz y refuerzo (banda, estado, comandos /, ganchos)
 ├── skill "drystone-audit" cómo conducir una fase: guion primero, citar siempre, no cerrar sin cubrir
 └── servidor MCP "drystone" (stdio, `drystone mcp --project <slug>`)
       └── motor existente: project, snapshot, facts, phases, logbook, live, privacy
```

Principio: **toda regla que importe para la auditoría vive en el servidor**. El mod y la skill guían y refuerzan, pero ninguna garantía depende de ellos ni del modelo.

## 4. Herramientas MCP y código que reutilizan

Todas devuelven texto acotado, con credenciales enmascaradas y el contenido de la cuenta marcado como no confiable. Ninguna devuelve datos crudos completos: resúmenes y lectura paginada.

| Herramienta | Qué hace | Reutiliza |
|---|---|---|
| `project_status` | Proyecto, cuenta, regiones, foto vigente, fase activa y puntos obligatorios pendientes | `project/store.py`, `phases/progress.py` (`summarize_phase`), `cli/project_snapshot.py` (`snapshot_summary`) |
| `snapshot_inventory` | Verifica la cuenta por STS, toma el inventario sellado y propone regiones. Tarea en segundo plano | `verify_project_account`, `take_inventory_snapshot` |
| `snapshot_full` | Toma la foto completa en las regiones confirmadas. Tarea en segundo plano | `take_full_snapshot`, `save_regions` |
| `snapshot_status` | Avance de la tarea, huecos (`access_denied`, `service_disabled`, `error`) y permisos que faltan | `project/coverage.py` |
| `snapshot_retry` | Reintenta los colectores fallidos en una foto complementaria | `retry_snapshot_step` |
| `phase_start` / `phase_status` | Abre la fase, devuelve guion, estado de cada punto y aviso de orden | `phases/loader.py`, `phases/progress.py` (`start_phase`, `get_point_state`) |
| `phase_facts` | Hechos derivados de la fase, resumidos | `facts/*`, lógica de `_fact_summaries` en `ai/agent.py` |
| `read_evidence` | Lectura de una clave de evidencia con filtro y paginación | `ai/evidence_reader.py` |
| `point_resolve` | Resuelve un punto (`reviewed`, `not_applicable`, `blocked`) con citas | `record_resolution`, `logbook/citations.py` (`check_citation`) |
| `finding_record` | Registra un hallazgo con evidencia citada | `record_finding` |
| `phase_close` | Intenta cerrar. Rechaza y lista lo pendiente si falta algo | `close_phase` |
| `aws_run` | Ejecuta un comando del CLI de AWS sin shell, guarda la salida como artefacto y devuelve la vista acotada | `live/__init__.py` (`parse_aws_command`, `classify`, `run_aws`, `model_view`) |
| `web_read` | Lee una página y guarda copia de lo citado | `live/web.py` |

El servidor escribe en la bitácora cada llamada que cambia estado. No espera a que el modelo lo anote.

**No se porta:** el bucle del agente, `agent_protocol.py`, el almacén de hilos, el resumen de historial, los backends y la pantalla de chat. Se congelan como referencia y no se amplían durante el spike.

## 5. Garantías que da el servidor

1. Las llamadas de la foto las ejecutan los colectores, no el modelo. Lo no recogido queda como hueco, nunca como vacío.
2. Las evidencias se guardan y se firman en disco antes de responder.
3. Un punto obligatorio solo se resuelve con citas que `check_citation` valida contra la foto o los artefactos.
4. `phase_close` falla mientras haya obligatorios pendientes y devuelve la lista.
5. Ninguna salida llega al modelo sin pasar por el enmascarado de credenciales (`privacy_gate`, `mask_credentials`).
6. Las credenciales de AWS salen del perfil del proyecto. El modelo no las ve, y la cuenta se verifica por STS antes de cada recogida o comando.

## 6. Mod de Claude Code (mínimo para el spike)

- **Activación:** solo hace algo si el directorio de trabajo es un proyecto de Drystone (existe su marcador). Fuera de ahí todos los ganchos llaman a `next(e)` sin tocar nada.
- **Banda encima del prompt:** `Fase 1 · 7/12 obligatorios · foto sellada <fecha>`.
- **Línea de estado:** cuenta y proyecto.
- **Gancho `tool.call` sobre Bash:** deniega `aws ...` y remite a `aws_run`, para que todo comando pase por el registro y el enmascarado del servidor.
- **Gancho `prompt.compose`:** añade una sección con la fase activa y los puntos pendientes.
- **Comandos `/`:** `/fase` (estado) y `/pendientes`.
- **Aprobación:** los comandos del guion se aprueban una vez por fase (estado guardado en el mod) y los libres uno a uno, con la confirmación de permisos del arnés.

**Fuera del spike:** el panel lateral completo de fases.

## 7. Activación en el día a día

- Durante el spike: alias `drystone-audit` que lanza `claude --plugin-dir mods/drystone-audit`, con `.mcp.json` en el directorio del proyecto de auditoría.
- Sin el alias, Claude Code arranca sin nada de Drystone.
- El mod vive en el repo (`mods/drystone-audit/`), no en una carpeta temporal.

## 8. Pasos

TDD como en el resto del repo. Cada paso deja algo comprobable. El spike solo añade `drystone/mcp/`, `mods/drystone-audit/`, `skills/drystone-audit/` y sus tests. No modifica módulos existentes, para no chocar con el trabajo en `main`; si algo necesita un cambio, se anota en la nota final.

| # | Paso | Resultado comprobable |
|---|---|---|
| S0 | Elegir el SDK de MCP para Python; entrada `drystone mcp --project <slug>` por stdio; herramienta `project_status` | Claude Code lista el servidor y responde `project_status` |
| S1 | Lectura: `phase_start`, `phase_status`, `phase_facts`, `read_evidence` (enmascarado y paginado) | El agente explica la fase 1 sobre una foto de prueba |
| S2 | Escritura: `point_resolve`, `finding_record`, `phase_close` con citas validadas | Cerrar con pendientes falla; cerrar con todo citado funciona |
| S3 | Foto: `snapshot_inventory`, `snapshot_full`, `snapshot_status`, `snapshot_retry` en segundo plano | Foto de prueba (Stubber) sin bloquear el chat |
| S4 | En vivo: `aws_run`, `web_read` | Comando registrado como artefacto, salida enmascarada |
| S5 | Skill de conducción y mod mínimo (sección 6) | Banda visible; `aws` por Bash denegado; nada activo fuera de un proyecto |
| S6 | Prueba real de la fase 1 con una cuenta AWS, de principio a fin | Nota de decisión (sección 9) |

**Límite de tiempo:** dos días de trabajo efectivo para S0–S5 y una sesión para S6. Pasarse es en sí un resultado que hay que anotar.

## 9. Criterios de decisión (rellenados el 2026-11-26)

Base: pruebas reales con Claude Code v2.1.332 sobre el proyecto `test` (foto existente) y sobre un segundo proyecto (creado, inventario, regiones y foto completa tomados desde el MCP contra la cuenta real, solo lectura). Suite completa del repositorio en verde (3698 pasan, 1 omitido) y 17 tests del mod.

| Pregunta | Resultado |
|---|---|
| ¿El agente sigue el guion sin empujarle? | Sí. Responde solo a lo preguntado, sugiere un paso, el resumen sale con el formato fijo y se corrige solo cuando se equivoca. |
| ¿`phase_close` bloquea de verdad con obligatorios pendientes? | Sí en tests (lista los pendientes; cerrar con limitaciones exige confirmación y motivo). No se ha cerrado ninguna fase real todavía. |
| ¿Llega algo sin enmascarar al modelo? | No se ha visto ninguna fuga. El problema fue el contrario: exceso de enmascarado (cuenta propia, citas, CIDR privados). La cuenta y las citas se corrigieron (04d, 04g); los CIDR quedan pendientes. |
| ¿La aprobación de comandos es aceptable? | Sí. Diálogo propio de Drystone (*elicitation*, protocolo 2026-07-28) para hallazgos, cierre con limitaciones, creación de proyecto, regiones y `aws_run`; si no hay confirmación no se hace nada. |
| ¿El contexto aguanta una fase completa? | Aguantó las sesiones probadas, con lectura paginada e índice de evidencias. Falta una fase completa de principio a fin. |
| ¿Qué echo en falta de la pantalla actual? | Lo cubre el mod: banda con fase y progreso, panel con los puntos, avisos «Anotado» y `/fase`, `/pendientes`, `/resumen`. |
| ¿Funciona la dinámica de «escriba»? | Sí, con un hook `Stop` y un extractor en segundo plano (no con herramientas del agente): notas verificadas con citas, punto tratado al aceptar una conclusión con evidencia, avisos cuando el motor rechaza algo. |

**Decisión: Seguir.** El arnés (Claude Code) sustituye al chat y al agente propios; el servidor MCP es la interfaz del motor. La rama se integra en `main` tras el ticket 04h; la retirada del código antiguo va en tickets aparte.

Desviaciones respecto a este plan, decididas durante el spike:
- La captura (S3) se hizo dentro del MCP como proceso independiente con estado en disco, no fuera del spike.
- El escriba es automático por hook `Stop` + extractor, en lugar de que el agente llame a herramientas de registro.
- El agente arranca solo con las herramientas de Drystone (`--tools ""`, MCP estricto); por eso las reglas de conducta van por `--append-system-prompt-file` y no como skill.
- Las confirmaciones usan el flujo `Resolve`/`Elicit` del SDK `mcp` 2.x, que funciona con ambas versiones del protocolo.
- El mod es un plugin aparte (`plugins/drystone-mod`) que solo lee `mcp/ui_state.json`.
- El punto 1.1 se resuelve solo con la identidad que hizo la captura (manifiesto) y la cuenta verificada por STS.

Pendiente tras integrar:
- Retirar el chat y la pantalla de proyecto de la TUI, `ai/agent.py` y `agent_protocol` (antes, mover `_fact_summaries` y `_run_fact`, que usa el MCP).
- Replantear T7G: 04d (explorador) descartado, 04e–05b sustituidos por el spike, 06–14 a reevaluar; marcar lo obsoleto en la spec y en `PLAN.md`.
- Motor: colector de network ACLs; no enmascarar CIDR privados; hallazgos propuestos dentro de la bitácora (hoy en `mcp/proposed_findings.jsonl`); punto en las notas (hoy en el estado del escriba).
- Probar una fase completa con cierre real.

## 10. Riesgos conocidos

- **API de mods reciente:** puede cambiar. El mod es la capa más frágil, y por eso no guarda ninguna garantía.
- **Datos del cliente:** van al servicio de Anthropic. Hoy ya ocurre con `ClaudeCodeBackend`, pero hay que confirmar que es aceptable para cada cliente.
- **Tiempo máximo de las herramientas MCP:** la foto completa tarda minutos, por eso se ejecuta como tarea en segundo plano con consulta de estado.
- **El modelo puede no llamar a las herramientas de registro:** lo obligatorio lo cubre `phase_close`, y la dinámica de "escriba" se evalúa en S6.
- **Trabajo en paralelo en `main`:** el otro equipo sigue con el chat (últimos commits de T7G). Conviene decidir si se pausa esa línea mientras dura el spike.
