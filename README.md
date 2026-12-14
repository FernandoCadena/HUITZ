# HUITZ

**AI Offensive Security** — *Plataforma mexicana de automatización de pentesting con IA.*

HUITZ es una plataforma autónoma de pentesting: un motor en Go que conduce
modelos de IA a través de un bucle con frenos para realizar pruebas de
intrusión **autorizadas**. Un agente planifica *intents*, ejecuta herramientas
reales (suite de Kali) en un sandbox, y escribe los resultados de vuelta como
*assets* y *findings* — y cada acción pasa por scope, deny gates, aprobación
humana, presupuestos y una bitácora de auditoría antes de ejecutarse.

Inspirada en la arquitectura de [ARTEX](https://github.com/BaaRai/ARTEX)
(código propio, no derivado), simplificada a un backend sin UI gráfica.

> **Solo para pruebas autorizadas.** HUITZ se niega a actuar fuera del scope
> declarado y nunca puede alcanzar rangos internos/reservados. Las herramientas
> intrusivas y de credenciales requieren aprobación humana explícita por diseño.

---

## Arquitectura

```
cmd/huitz ── API HTTP (JSON, bearer token)
                │
          internal/engine ── bucle autónomo planner→worker (tool-use LLM)
            │   │   │
            │   │   └─ internal/llm ── Anthropic · OpenAI-compat · Ollama
            │   └───── internal/guard ── allow/deny/approval + budgets
            │           internal/scope ── scope (dominios/CIDR) + never-list
            │           internal/sandbox ── ejecución acotada (local; Docker en fase 2)
            │           internal/tools ── catálogo Kali
            │           internal/skills ── playbooks cargables (SKILL.md)
            └───────── internal/store ── SQLite (dos grafos + evidencia + auditoría)
```

**Dos grafos, una bitácora** (idea de ARTEX):
- *Asset graph* (`assets`, `asset_edges`): qué existe del objetivo.
- *Exploration graph* (`intents`): qué se intentó, qué produjo y por qué.
- Los *findings* se enlazan a los `commands` que los prueban; todo acción
  autónoma añade una línea a `audit_events`.

## Frenos (guardrails)

1. **Scope** — cada acción se valida contra dominios/CIDR autorizados; la
   *never-list* (loopback, link-local/metadata, RFC1918, …) gana siempre, aun
   si el operador equivoca una regla. Una empresa sin scope no corre.
2. **Guard** — `deny` (clases fuera de charter: destrucción, DoS, mass-targeting)
   es inapelable; `allow` solo por prefijo de argv bendecido; todo lo demás va a
   **aprobación humana**.
3. **Budgets** — turnos, tokens, tool-calls y wall-clock por task.
4. **Sandbox** — ejecución endurecida al correr nativo en Kali: workdir por
   task, env limpio (sin filtrar secretos/HUITZ_*), rlimits vía `prlimit`, drop
   opcional a un usuario sin privilegios, y wrapper opcional `firejail`/`bwrap`.
   `HUITZ_ALLOW_TOOL_EXEC=0` por defecto (dry-run seguro).
5. **Auditoría** — bitácora inmutable de cada decisión, gate y comando.

## Instalación en Kali (recomendada)

HUITZ está pensada para correr **nativa en Kali Linux** y reutilizar su suite ya
instalada. Desde un checkout del repo:

```bash
sudo ./deploy/install-kali.sh
```

Instala HUITZ en `/opt/huitz`, crea el usuario de servicio `huitz`, el estado en
`/var/lib/huitz`, la config en `/etc/huitz/huitz.env` y un servicio systemd.
Luego edita la config y arranca:

```bash
sudo nano /etc/huitz/huitz.env     # LLM key, API token, HUITZ_ALLOW_TOOL_EXEC=1
sudo systemctl start huitz
journalctl -u huitz -f
```

Comprueba qué herramientas del catálogo están instaladas:

```bash
huitz doctor
```

## Quick start (desde fuente)

```bash
go build -o huitz ./cmd/huitz

HUITZ_API_TOKEN=$(openssl rand -hex 24) \
HUITZ_LLM_PROVIDER=anthropic \
HUITZ_LLM_MODEL=claude-sonnet-4-5 \
HUITZ_LLM_API_KEY=sk-ant-... \
HUITZ_ALLOW_TOOL_EXEC=1 \
./huitz serve
```

Sin `HUITZ_API_TOKEN`, HUITZ genera un *setup token* y lo imprime una vez.

### Flujo mínimo (API)

```bash
TOK="Authorization: Bearer $HUITZ_API_TOKEN"
# 1) Engagement + scope autorizado
CO=$(curl -s -XPOST localhost:8799/api/companies -H "$TOK" -d '{"name":"acme"}' | jq -r .id)
curl -s -XPOST localhost:8799/api/companies/$CO/scope -H "$TOK" \
  -d '{"kind":"domain","value":"example.com","note":"autorizado por contrato"}'
# 2) Lanzar una task autónoma con skills
curl -s -XPOST localhost:8799/api/tasks -H "$TOK" \
  -d "{\"company_id\":\"$CO\",\"goal\":\"enumerar superficie web y triage\",
       \"skills\":[\"subdomain-enum\",\"web-quick-triage\"]}"
# 3) Revisar/aprobar acciones intrusivas
curl -s localhost:8799/api/tasks/<id>/approvals?pending=true -H "$TOK"
curl -s -XPOST localhost:8799/api/approvals/<id>/decide -H "$TOK" -d '{"approved":true,"by":"tu-nombre"}'
```

## Configuración (env)

| Variable | Default | Descripción |
|---|---|---|
| `HUITZ_ADDR` | `127.0.0.1:8799` | Dirección de escucha HTTP |
| `HUITZ_DB` | `huitz.db` | Base SQLite |
| `HUITZ_DATA_DIR` | `huitz-data` | Artefactos por task |
| `HUITZ_API_TOKEN` | *(generado)* | Token bearer de la API |
| `HUITZ_LLM_PROVIDER` | `anthropic` | `anthropic` · `openai` · `ollama` |
| `HUITZ_LLM_BASE_URL` | *(default del proveedor)* | Endpoint OpenAI-compat / Ollama |
| `HUITZ_LLM_MODEL` | `claude-sonnet-4-5` | Modelo |
| `HUITZ_LLM_API_KEY` | — | Clave del proveedor |
| `HUITZ_ALLOW_TOOL_EXEC` | `false` | Habilita ejecución real de tools |
| `HUITZ_ALLOW_PREFIXES` | — | Prefijos de argv bendecidos (autorun sin aprobación), ej. `nmap -sT; httpx; curl -I` |
| `HUITZ_SANDBOX_WRAP` | `none` | Wrapper de aislamiento: `none`·`firejail`·`bwrap`·`auto` |
| `HUITZ_RUN_USER` | — | Usuario al que se baja cada tool (si HUITZ corre como root) |
| `HUITZ_SKILLS_DIR` | `skills` | Directorio de skills a cargar |
| `HUITZ_BUDGET_*` | varios | `TURNS`, `TOKENS`, `TOOL_CALLS`, `WALL_MINUTES` |

## Skills

Las skills son *playbooks* independientes (`SKILL.md` con frontmatter) que se
cargan desde `HUITZ_SKILLS_DIR` y se activan por task. Incluye un set por
defecto más la librería [claude-red](https://github.com/SnailSploit/claude-red)
(MIT, ver `skills/claude-red/LICENSE` y `NOTICE.md`). Una skill es **solo guía**:
no relaja ningún guardrail — la ejecución sigue pasando por guard, scope,
sandbox, budget y auditoría.

## Estado / roadmap

- **Fase 1 (hecho):** dominio, config, store SQLite, scope+guard+budgets,
  proveedores LLM, catálogo Kali, skills cargables, motor autónomo con
  aprobación/resume, API HTTP + CLI. Tests de las piezas de seguridad.
- **Fase 2 (hecho):** ejecución nativa en Kali — descubrimiento de tools
  (`huitz doctor`), sandbox endurecido (workdir, env limpio, rlimits, drop de
  privilegios, firejail/bwrap opcional), ingestión automática de salidas
  (nmap XML, httpx/dnsx/subfinder JSON) al grafo de assets filtrada por scope,
  e instalador systemd. Tests nuevos.
- **Fase 3 (pendiente):** captura de tráfico (MITM) como evidencia por finding,
  retests de findings, separación real planner/worker, notificaciones, reportes,
  PostgreSQL conmutable, y un dashboard mínimo opcional (tokens de marca listos).

> Nota de seguridad (Kali-native): al correr sin un egress proxy, el scope a
> nivel de red no se impone por sandbox de red. Los frenos primarios son el
> pre-check de scope sobre el argv + guard (deny/approval) + budgets + auditoría.

## Licencia

Código de HUITZ: pendiente de definir por el autor. Las skills vendorizadas bajo
`skills/claude-red/` conservan su licencia MIT original.
