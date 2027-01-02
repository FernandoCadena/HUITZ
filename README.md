<p align="center">
  <img src="docs/brand/huitz-banner-v2.png" alt="HUITZ — Connected Intelligence · AI Security Platform" width="880">
</p>

<h1 align="center">HUITZ</h1>

<p align="center">
  <strong>Connected Intelligence · AI Security Platform</strong><br>
  <em>Plataforma mexicana 🇲🇽 de pentesting ofensivo autónomo con IA.</em>
</p>

---

HUITZ (del náhuatl *huitzitzilin*, colibrí) es una **plataforma mexicana** autónoma
de pentesting: un motor en Go que conduce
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

## Capacidades

**Razonamiento de pentester + adversario persistente.** El motor no se queda en
subdominios/directorios: hace *fingerprint* completo del entorno, mapea
**versión → CVE automáticamente** (searchsploit local al registrar un
producto+versión), **auto-detecta funcionalidad** (uploads, JSON/XML/serializado,
GraphQL) y **parámetros sospechosos** (`file=`→LFI, `url=`→SSRF, `id=`→IDOR…) a
partir de la salida de las tools y los convierte en *hipótesis rastreables* en la
frontera de cobertura. Razona las **clases de vuln que aplican** al lenguaje/tech
y **construye la cadena de ataque** paso a paso.

- **Cadena de ataque** como objeto de primera clase + grafo visual (LFI → leer
  config → subir webshell → RCE), y **loot** (credenciales, rutas, tokens, logs)
  para evidenciar impacto y habilitar movimiento lateral.
- **Testing autenticado**: credenciales/cookie de sesión por engagement para
  atacar la superficie *detrás del login* (IDOR, lógica de negocio, admin).
- **SAST → DAST**: revisión de código previa que dirige el pentest dinámico.
- **Evidencia por efecto** + ledger a prueba de manipulación + proxy MITM que
  **impone scope a nivel de red** y captura todo el tráfico.
- **Auto-chequeo de progreso** (no se queda en recon) y **dead-ends** persistentes.
- **Reporte** con CVSS, remediación y resumen ejecutivo (HTML/Markdown).
- **Multiusuario**: rol *admin* (ve todo, gestiona usuarios) y *member* (solo sus
  engagements; el resto de la plataforma es compartido), en web **y** API
  (API keys por usuario). UI **bilingüe EN/ES**.
- **Catálogo de 95 herramientas** Kali (recon, web, binario/RE, cloud, forense,
  OSINT) + **130+ skills** cargables.

<p align="center">
  <img src="docs/screenshots/attack-chain.png" alt="Cadena de ataque + loot" width="90%">
  <br><em>Cadena de ataque con estado por paso + botín (loot) recolectado.</em>
</p>
<p align="center">
  <img src="docs/screenshots/findings.png" alt="Hallazgos agrupados por engagement" width="90%">
  <br><em>Hallazgos agrupados por engagement, severos primero.</em>
</p>
<p align="center">
  <img src="docs/screenshots/users.png" alt="Administración de usuarios" width="90%">
  <br><em>Roles de usuario: admin gestiona cuentas; los miembros ven solo lo suyo.</em>
</p>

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

   > **Metadata de nube (169.254.169.254) y las skills `cloud-*`.** La never-list
   > bloquea que **HUITZ se conecte directamente** a la IP de metadatos (IMDS) y a
   > rangos link-local/internos **desde su propia máquina** — porque eso leería las
   > credenciales de nube del *host donde corre HUITZ*, no las del objetivo:
   > auto-compromiso y falso positivo garantizado. **No** estorba al testing de nube,
   > que se hace de otra forma:
   > - **SSRF a IMDS:** el payload con `169.254.169.254` se envía al **target**; la
   >   prueba es la respuesta del target o un **callback OOB** (`internal/oob`). La IP
   >   viaja como dato en el payload, no como una conexión de HUITZ, así que **no** la
   >   bloquea la never-list.
   > - **Auditoría cloud (AWS/Azure/GCP):** con credenciales **autorizadas** del
   >   operador contra las **APIs públicas** del proveedor (`*.amazonaws.com`,
   >   `*.googleapis.com`, …), que sí son alcanzables. Ahí operan `offensive-cloud`,
   >   `cloud-and-infra-security`, etc.
   > - **Post-explotación:** si ya hay RCE en el target, el comando que lee la metadata
   >   corre **en el target** (su contexto/IMDS), no en HUITZ.
   >
   > En resumen: el bloqueo protege a HUITZ y evita falsos positivos; el pentest de
   > nube real pasa por el target o por las APIs del proveedor. Por eso la entrada
   > de la never-list **no se quita**.

   > **Pentest INTERNO (RFC1918).** Por defecto la never-list también bloquea los
   > rangos privados (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, ULA) — correcto
   > para un engagement externo. Para un **pentest interno autorizado**, donde el
   > target legítimamente es una IP privada (p. ej. `10.20.30.40`), activa
   > **`HUITZ_ALLOW_PRIVATE_RANGES=1`**: deja de bloquear esos rangos para que puedas
   > agregarlos al scope. **loopback y link-local/metadata siguen bloqueados** aun en
   > este modo. Úsalo solo en redes que tengas permiso de probar.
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
`/var/lib/huitz`, la config en `/etc/huitz/huitz.env` y un servicio systemd. Por
defecto instala también **bbot** (orquestador OSINT) con pipx; usa `--no-bbot`
para omitirlo. El resto de la suite ofensiva se reutiliza de Kali (ver `huitz
doctor`). Luego edita la config y arranca:

```bash
sudo nano /etc/huitz/huitz.env     # LLM key, API token, HUITZ_ALLOW_TOOL_EXEC=1
sudo systemctl start huitz
journalctl -u huitz -f
```

### ARM64 / Apple Silicon (Kali ARM en Mac M1–M4)

HUITZ es **Go puro** (sin CGO, SQLite `modernc.org`), así que compila y corre
**nativo en arm64** sin cambios — el instalador hace `go build` en la propia
máquina y detecta la arquitectura. Para una Mac con Apple Silicon:

- Usa la imagen **Kali Linux ARM64** en UTM, Parallels o VMware Fusion (no la
  amd64, que iría emulada y lenta).
- Instala **Go para arm64** (`apt install golang` o el tarball oficial arm64);
  el instalador avisa si `GOARCH` no coincide con el host.
- Casi toda la suite de Kali tiene build arm64; `huitz doctor` marca lo que
  falte. Un binario puntual solo-x86 puede no estar disponible.
- **LLM local:** no corras el modelo *dentro* de la VM. Apunta el `worker` al
  **Ollama/LM Studio del host Mac** (Apple Silicon rinde muy bien) con
  `base_url` a la IP del host, o usa un `planner` en la nube (ver pool más
  abajo).

### Actualizar / migrar a una versión nueva

El desinstalador por defecto es **seguro para migración**: quita el programa y el
servicio pero **conserva tus datos** (DB SQLite + ledger de evidencia y su clave
de firma) y tu **config** (`/etc/huitz/huitz.env`, con secretos).

```bash
sudo ./deploy/uninstall-kali.sh            # quita el programa, conserva datos+config
git pull                                   # o checa el nuevo release
sudo ./deploy/install-kali.sh              # recompila; mantiene env y /var/lib/huitz
sudo systemctl start huitz
```

La base de datos se automigra: las tablas nuevas se crean al abrir, así que tus
engagements, findings y el ledger de evidencia siguen ahí tras actualizar.

Opciones del desinstalador:

```bash
sudo ./deploy/uninstall-kali.sh --backup   # respalda datos+config a un .tar.gz antes de quitar
sudo ./deploy/uninstall-kali.sh --purge    # BORRA datos, config y el usuario (irreversible)
sudo ./deploy/uninstall-kali.sh --purge --backup --yes
```

`--purge` destruye la clave de firma de la evidencia: los findings dejan de ser
verificables criptográficamente. Combínalo con `--backup` si quieres poder volver.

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

**Autenticación de la API — dos modos:**
- **Token admin estático** (`HUITZ_API_TOKEN`): acceso total, sin multiusuario.
- **API keys por usuario** (`hz_…`): cada cuenta crea sus claves en *Configuración → Claves API*. Una clave lleva el **rol y la propiedad** de su dueño, igual que la web: un miembro solo ve/opera sus propios engagements. Solo se guarda el hash (SHA-256); la clave se muestra una sola vez.

```bash
# Con una API key por usuario:
TOK="Authorization: Bearer hz_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
```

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
# 4) Entregable: informe del engagement (findings + recibos + cobertura)
curl -s "localhost:8799/api/companies/$CO/report?format=md" -H "$TOK" -o informe.md
huitz report "$CO" --format html --out informe.html   # o desde la CLI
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
| *(o en la web)* | | El LLM también se configura en **Settings → LLM configuration** de la interfaz web (provider, base URL, modelo, API key). Lo guardado ahí **sobrescribe** estas variables y se aplica a la siguiente task sin reiniciar; la clave se guarda solo en este host y nunca se muestra de vuelta. Incluye botón *Test connection*. |
| `HUITZ_LLM_POOL` | — | JSON opcional: varios perfiles con `name`, `roles` (`planner`/`worker`/`judge`/`any`) y `priority`. El motor enruta cada rol al mejor perfil sano con fallback. Vacío = el perfil `HUITZ_LLM_*` sirve todo |
| `HUITZ_ALLOW_TOOL_EXEC` | `false` | Habilita ejecución real de tools |
| `HUITZ_EGRESS_PROXY` | `true` | Proxy de egreso MITM por task: impone scope a nivel de red y captura todo el tráfico como evidencia (requiere `HUITZ_ALLOW_TOOL_EXEC=1`) |
| `HUITZ_ALLOW_PREFIXES` | — | Prefijos de argv bendecidos (autorun sin aprobación), ej. `nmap -sT; httpx; curl -I` |
| `HUITZ_ORCHESTRATOR` | `single` | `single` (un solo agente) o `planner-worker` (planner trabaja la frontera de cobertura y lanza workers acotados) |
| `HUITZ_WORKER_TOOL_CALLS` | `6` | Tope de tools por worker antes de reportar al planner (solo `planner-worker`) |
| `HUITZ_EXEC_MODE` | `sandbox` | `sandbox` (cada comando aislado, one-shot) o `session` (todos los comandos de una task comparten un shell persistente: `cd`, variables exportadas y jobs en background con `&` persisten entre comandos) |
| `HUITZ_MCP_ENABLED` | `false` | Expone el endpoint MCP de solo-lectura en `POST /mcp` |
| `HUITZ_EVIDENCE_CAPTURE` | `interesting` | Qué flujos guarda el ledger: `interesting` (omite el diluvio de 404), `all`, o `2xx` (solo respuestas exitosas) |
| `HUITZ_SEARCH_PROVIDER` | `duckduckgo` | Búsqueda en internet para el agente (tool `web_search`): `duckduckgo` (sin clave, por defecto) · `tavily`·`serper`·`brave`·`searxng` (con clave). `none` para desactivar |
| `HUITZ_SEARCH_API_KEY` | — | Clave del proveedor de búsqueda (no aplica a `duckduckgo`) |
| `HUITZ_SEARCH_URL` | — | Base URL de SearXNG (solo `searxng`) |
| `HUITZ_OOB_ENABLED` | `false` | Arranca el webhook de interacción out-of-band (listener aparte, sin auth, alcanzable por los targets) |
| `HUITZ_OOB_ADDR` | `0.0.0.0:8800` | Dirección de escucha del webhook OOB (debe ser alcanzable por el target) |
| `HUITZ_OOB_PUBLIC_URL` | — | URL base que el agente incrusta en payloads ciegos, ej. `http://scanner.example:8800` o un túnel |
| `HUITZ_SANDBOX_WRAP` | `none` | Wrapper de aislamiento: `none`·`firejail`·`bwrap`·`auto` |
| `HUITZ_RUN_USER` | — | Usuario al que se baja cada tool (si HUITZ corre como root) |
| `HUITZ_TOOL_PATH` | — | Directorios extra (separados por `:`) donde buscar herramientas, antepuestos al PATH. El sandbox hereda el PATH del proceso + ubicaciones comunes de Kali (`/root/go/bin`, `~/.local/bin`, `/snap/bin`…); usa esto si instalaste tools en otra ruta |
| `HUITZ_SKILLS_DIR` | `skills` | Directorio de skills a cargar |
| `HUITZ_BUDGET_*` | varios | `TURNS`, `TOKENS`, `TOOL_CALLS`, `WALL_MINUTES` |
| `HUITZ_WEB_ENABLED` | `true` | Sirve la interfaz web en `/` |
| `HUITZ_COOKIE_SECURE` | `false` | Marca `Secure` en la cookie de sesión (actívalo tras un proxy TLS) |
| `HUITZ_FORCE_PASSWORD_CHANGE` | `true` | Obliga a cambiar la contraseña por defecto en el primer login |
| `HUITZ_DEFAULT_USER` | `kd3n4` | Operador sembrado en el primer arranque |
| `HUITZ_DEFAULT_PASS` | `kd3n4` | Contraseña inicial (debe cambiarse al entrar) |

## Solución de problemas: red/DNS (VPN + VMware NAT) y modelo local

Si el motor falla con un error como
`dial tcp: lookup api.anthropic.com on 192.168.2.2:53: no such host`, **no es un
bug de HUITZ**: es **DNS/ruteo del Kali**. Las llamadas al LLM salen por la red del
SO (no por el proxy de scope), así que es el resolver del VM el que no resuelve.

Es típico con **VPN en el host (macOS) + VM en modo NAT**: la NAT de VMware
(`vmnet8`) sale por la interfaz del host; cuando la VPN toma la ruta por defecto, el
forwarder DNS del NAT (`192.168.2.2`) se queda apuntando a lo viejo, o la VPN
bloquea el subnet del NAT.

**Diagnóstico (en el Kali):** separa DNS de ruteo.

```bash
ping -c1 1.1.1.1            # ¿hay ruta a internet?
getent hosts api.anthropic.com   # ¿resuelve DNS?
```

- `ping` OK pero `getent` falla → **solo DNS**: fija un resolver público.

  ```bash
  sudo nmcli con mod "$(nmcli -t -f NAME con show --active | head -1)" \
    ipv4.ignore-auto-dns yes ipv4.dns "1.1.1.1 8.8.8.8" \
    && sudo nmcli con up "$(nmcli -t -f NAME con show --active | head -1)"
  ```

- `ping` también falla → la **VPN no rutea el NAT**. En el **macOS**: conecta la VPN
  **primero** y luego **reinicia la red de VMware** para que `vmnet8` tome la ruta/DNS
  nuevos (VMware Fusion):

  ```bash
  sudo "/Applications/VMware Fusion.app/Contents/Library/services/services.sh" --stop
  sudo "/Applications/VMware Fusion.app/Contents/Library/services/services.sh" --start
  ```

  O permite **tráfico LAN/local** en el cliente VPN (añade `192.168.2.0/24` al
  split-tunnel, desactiva el kill-switch). Si **no** necesitas que el VM pase por la
  VPN, usa el adaptador en **Bridged**. Ojo: si tu target interno vive **detrás de la
  VPN**, deja **NAT** (el VM hereda la VPN del host) y arregla solo el DNS.

**Fallback recomendado para engagements internos sin internet estable: modelo
local.** Así HUITZ no depende de resolver `api.anthropic.com` y la VPN queda solo
para alcanzar el target:

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5:14b
ollama serve &
```

En **Settings → LLM**: provider `ollama`, Base URL `http://127.0.0.1:11434`, modelo
`qwen2.5:14b` (o el que bajes). El motor corre **offline**; `searchsploit` y `nuclei`
siguen locales (solo la investigación de CVEs por web queda sin internet).

## SAST previo al pentest

Si configuras `HUITZ_SOURCE_DIR` con un **código fuente autorizado**, el agente
ejecuta un **análisis estático (SAST)** antes de las pruebas dinámicas: HUITZ trae
un escáner propio (`tools/sast-audit`, Python sin dependencias) que revisa
Java/JS/TS/Python/PHP/Go buscando *sinks* vulnerables y los reporta con
`archivo:línea`, CWE y severidad. Esos hallazgos se guardan como conclusiones y
**dirigen el pentest dinámico** hacia debilidades reales del código (ej. un sink
SQL en el parámetro de login → probar SQLi ahí). La tool del agente es `run_sast`,
confinada al directorio autorizado; el escaneo es de solo lectura y sin red.
`huitz doctor` indica si el escáner y el código están listos.

El escáner se incluye por conveniencia; su KB deriva de **PayloadsAllTheThings**
(MIT). Ver `tools/sast-audit/NOTICE.md`.

## Interfaz web

Con `HUITZ_WEB_ENABLED=true` (por defecto) HUITZ sirve una UI server-rendered en
`/` — sin SPA ni JavaScript — para operar engagements, scope, tasks, aprobaciones
y findings. La API JSON sigue viviendo bajo `/api/*` con su token bearer, separada
de la UI.

**Credencial inicial:** `kd3n4` / `kd3n4`. Por buenas prácticas, la cuenta nace
con *must-change* y **obliga a definir una contraseña nueva en el primer login**
(desactívalo con `HUITZ_FORCE_PASSWORD_CHANGE=0` si de verdad lo necesitas).

**Defensas de la UI** (estándar OWASP para apps web):

- Contraseñas con **bcrypt** (cost 12); política mínima (≥10 chars, distinta del usuario).
- **Sesiones opacas** del lado servidor: el token va en cookie `HttpOnly`,
  `SameSite=Lax` y `Secure` (configurable); en la base solo se guarda su `sha256`.
- **CSRF** con token sincronizador por sesión en cada formulario + chequeo de
  *same-origin*; el formulario de login usa un token *double-submit* pre-sesión.
- **Bloqueo por fuerza bruta**: 5 intentos fallidos → cuenta bloqueada 15 min;
  mensajes de error uniformes para no filtrar usuarios válidos.
- **MFA (TOTP)** opcional y **desactivado por defecto**; se activa por operador en *Settings*.
- **Cabeceras**: CSP estricta (`default-src 'none'`), `X-Frame-Options: DENY`,
  `nosniff`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, y HSTS cuando
  la cookie es `Secure`.

## Skills

Las skills son *playbooks* independientes (`SKILL.md` con frontmatter) que se
cargan desde `HUITZ_SKILLS_DIR` y se activan por task. Están **consolidadas en una
sola carpeta genérica**, `skills/library/` (130+ skills). Una skill es **solo guía**:
no relaja ningún guardrail — la ejecución sigue pasando por guard, scope, sandbox,
budget y auditoría.

### Créditos de las skills

El detalle por skill está en [`skills/library/CREDITS.md`](skills/library/CREDITS.md).
Provienen de tres fuentes:

| Fuente | Skills | Licencia |
|---|---|---|
| HUITZ (propias) | `subdomain-enum`, `web-quick-triage` | AGPL-3.0 |
| [claude-red](https://github.com/SnailSploit/claude-red) | 79 playbooks `offensive-*` | **MIT** — `skills/library/LICENSE-MIT.claude-red` |
| [ARTEX](https://github.com/BaaRai/ARTEX) | 14 playbooks | **AGPL-3.0** — `skills/library/LICENSE-AGPL-3.0.artex` |
| [ARTEX Arsenal Kit](https://github.com/JoasASantos/artex-arsenal-kit) (Joas A Santos) | 29 playbooks `skills/library/arsenal-kit/*` (web/API, bug bounty, CVE research, code audit, exploit dev, AD, internal, mobile, cloud, RE, C2, red team, recon) | **MIT** — `skills/library/arsenal-kit/LICENSE-MIT.artex-arsenal-kit` |
| [HexStrike AI](https://github.com/0x4m4/hexstrike-ai) | 5 workflows de bug bounty `skills/library/bugbounty-workflows/*` (recon, vuln-hunting, business-logic, osint, file-upload, CTF, cloud) — solo las secuencias, re-expresadas | **MIT** — `skills/library/bugbounty-workflows/LICENSE-MIT.hexstrike` |
| [TALOS](https://github.com/axelrdz-4766/TALOS) | KB `skills/library/talos-kb/*` (metodología hecho-vs-intención, boards de privesc Linux/Windows, playbooks FreePBX y printer-stack, inventario de herramientas) | **PolyForm Noncommercial 1.0.0** — `skills/library/talos-kb/LICENSE`. ⚠️ Uso no comercial; quita esta carpeta para un build comercial. |
| HUITZ (propias, inspiradas en TALOS) | `capability-matrix`, `privesc-linux`, `privesc-windows` — contenido original | AGPL-3.0 |

Varios playbooks de ARTEX están, a su vez, adaptados de terceros (p. ej.
`zhaoxuya520/reverse-skill`, MIT); esas atribuciones se conservan dentro de cada
`SKILL.md`.

> **Licencia efectiva de la librería: AGPL-3.0.** Como la carpeta incluye material
> AGPL-3.0 (los playbooks de ARTEX), la colección **tal como se distribuye** queda
> regida por AGPL-3.0 (copyleft fuerte): distribuir HUITZ con esta carpeta —o
> correrlo como servicio de red— arrastra las obligaciones de AGPL (ofrecer el
> código del conjunto bajo AGPL y conservar los avisos). Los playbooks MIT siguen
> siendo MIT. Detalle y cómo evitarlo: [`skills/library/LICENSE`](skills/library/LICENSE)
> — en corto: saca los 14 de ARTEX del repo distribuido o cárgalos en runtime vía
> `HUITZ_SKILLS_DIR`, y el resto queda MIT + propio.

## Estado / roadmap

- **Fase 1 (hecho):** dominio, config, store SQLite, scope+guard+budgets,
  proveedores LLM, catálogo Kali, skills cargables, motor autónomo con
  aprobación/resume, API HTTP + CLI. Tests de las piezas de seguridad.
- **Fase 2 (hecho):** ejecución nativa en Kali — descubrimiento de tools
  (`huitz doctor`), sandbox endurecido (workdir, env limpio, rlimits, drop de
  privilegios, firejail/bwrap opcional), ingestión automática de salidas
  (nmap XML, httpx/dnsx/subfinder JSON) al grafo de assets filtrada por scope,
  e instalador systemd. Tests nuevos.
- **Fase 3 (en curso):** interfaz web endurecida (auth bcrypt, sesiones opacas,
  CSRF, lockout, MFA TOTP opcional, cabeceras CSP/HSTS) montada junto a la API;
  integración de los playbooks de ARTEX. Tests de auth nuevos. La página de una
  task transmite la salida de los comandos **en vivo por SSE** (consola en tiempo
  real en `GET /tasks/{id}/stream`); sin JavaScript hace auto-reload como respaldo.
  La UI también administra engagements/scope/tasks (borrar/cancelar), aprueba en
  lote y configura el LLM.
- **Tier 1 (hecho):** "findings con recibos". (A) Ledger de evidencia a prueba de
  manipulación — cada captura es content-addressed (sha256), encadenada por hash
  y firmada con Ed25519; `huitz evidence verify [task]` valida la cadena. (B)
  Egress proxy MITM por task que **impone el scope a nivel de red** (HTTP + CONNECT,
  CA propia por instalación) y rechaza lo fuera de charter. (C) Todo el tráfico de
  las tools se captura en streaming al ledger y se liga automáticamente a cada
  finding; se ve en la UI (sección *Traffic evidence*, con flow-viewer) y en
  `GET /api/tasks/{id}/evidence`.
- **Tier 2 (en curso):** retests de findings **(hecho)** — `huitz retest <id>`,
  `POST /api/findings/{id}/retest` y botón *Re-verify* en la UI re-ejecutan la
  prueba del finding bajo scope+guard+sandbox+egress, capturan evidencia fresca
  y un juez LLM dictamina `reproduced`/`fixed`/`inconclusive` (los comandos que
  requerirían nueva aprobación no se re-ejecutan solos).
  Cobertura de exploración **(hecho)** — frontera de superficies por task
  (pending/active/covered/skipped) que el agente llena con `add_coverage` /
  `mark_coverage`; se inyecta en el prompt para que el siguiente paso sea
  deliberado, y se ve en la UI y en `GET /api/tasks/{id}/coverage`.
  Separación planner/worker **(hecho, opt-in)** — con
  `HUITZ_ORCHESTRATOR=planner-worker` un planner (que no ejecuta) trabaja la
  frontera y despacha workers acotados (`HUITZ_WORKER_TOOL_CALLS`) que exploran
  una superficie a fondo y reportan; en este modo las acciones intrusivas se
  encolan para aprobación y se reportan sin bloquear la exploración (el modo
  `single` conserva el flujo interactivo de aprobación/resume).
  Side-questions **(hecho)** — el agente puede `ask_operator` a mitad de run: la
  tarea se bloquea, el operador responde (`POST /api/questions/{id}/answer` o el
  formulario en la UI) y el run se reanuda con la respuesta inyectada en el
  contexto.
  Multi-agente **(hecho)** — perfiles de agente reutilizables (rol +
  instrucciones + skills por defecto), sembrados en el primer arranque
  (`recon`, `web-app`, `exploit-review`) y editables por `GET`/`POST /api/agents`;
  en modo planner-worker el planner despacha workers bajo un perfil
  (`assign_worker agent=<name>`) y se listan en el dashboard. **Tier 2 completo.**
- **Tier 3 (en curso):** pool de LLMs **(hecho)** — `HUITZ_LLM_POOL` define varios
  perfiles con rol (`planner`/`worker`/`judge`/`any`) y `priority`; el motor
  enruta cada rol al perfil preferido sano, con health por fallos consecutivos,
  cooldown y fallback, y lo audita. Visible en `GET /api/llm/pool`. Así puedes
  usar un modelo grande para planear y uno rápido/barato para los workers.
  Conocimiento/RSI **(hecho)** — el agente guarda lecciones reutilizables con
  `record_lesson` (scope `generic` o una tech/tipo de objetivo); se recuerdan en
  el prompt de runs futuros cuando aplican al objetivo, con contador de uso, y el
  operador las cura (`GET`/`POST /api/lessons`, toggle enable).
  MCP **(hecho, solo-lectura)** — con `HUITZ_MCP_ENABLED=1` HUITZ expone un
  endpoint Model Context Protocol (JSON-RPC 2.0, bearer) en `POST /mcp` con tools
  de consulta (`huitz_list_companies/_findings/_assets/_coverage`,
  `huitz_verify_evidence`). **No se expone ejecución de tools por MCP** — correr
  herramientas sigue detrás de scope/guard/approval. Consumir servidores MCP
  externos queda como futuro (ejecutar tools de terceros sortearía los frenos).
  **Tier 3 completo.**
- **Tier 4 (en curso):** reportes de engagement **(hecho)** — `huitz report <id>
  --format md|html --out <path>`, o `GET /api/companies/{id}/report?format=md|html|json`,
  o el botón **View report** en la UI. El informe reúne hallazgos ordenados por
  severidad con sus recibos (comandos ligados + registros del ledger de evidencia),
  historial de re-verificación, brechas de cobertura, activos, tareas y una
  declaración de integridad de la cadena de evidencia. El HTML es autocontenido
  (estilos en línea, sin scripts ni assets externos) y apto para imprimir/guardar
  como PDF. (A)
  Webhook de interacción **out-of-band** **(hecho)** — con `HUITZ_OOB_ENABLED=1`
  HUITZ levanta un listener aparte (sin auth, alcanzable por los targets). Para
  vulnerabilidades ciegas (blind SSRF, blind SQLi/RCE, XXE, callbacks en
  cabeceras) el agente usa la tool `oob_url` indicando **la razón** que prueba y
  recibe una URL de callback única; la incrusta en el payload y verifica con
  `oob_check`. Si el target llama de vuelta, la petición entrante se registra como
  evidencia a prueba de manipulación ligada al task/finding, con su razón — prueba
  independiente del vuln. Visible en `GET /api/tasks/{id}/oob` y en la UI. **No
  sirve la API/UI ni refleja datos del atacante**; solo responde a tokens válidos.
  DNS-OOB queda como futuro (requiere un servidor DNS propio). (OOB)
  Pendiente: notificaciones, enriquecimiento, templates de task, archivado con
  integridad, screenshots, scheduler, PostgreSQL conmutable, Ghidra self-hosted.

> Nota de seguridad (Kali-native): con `HUITZ_EGRESS_PROXY=1` (default) el scope se
> impone también a nivel de red vía el proxy MITM por task. Si lo desactivas, los
> frenos primarios siguen siendo el pre-check de scope sobre el argv + guard
> (deny/approval) + budgets + auditoría. Las tools deben confiar en la CA de HUITZ
> (`<data>/ca/huitz-ca.pem`); el sandbox ya inyecta las variables de trust
> (SSL_CERT_FILE, CURL_CA_BUNDLE, REQUESTS_CA_BUNDLE, GIT_SSL_CAINFO,
> NODE_EXTRA_CA_CERTS) y el HTTP(S)_PROXY hacia el proxy del task.

## Créditos e ideas

HUITZ es código propio (no derivado), pero toma **ideas, metodología y catálogos**
de varios proyectos y herramientas. Gracias a:

**Proyectos (arquitectura, metodología y skills):**
- [ARTEX](https://github.com/BaaRai/ARTEX) (BaaRai) — arquitectura de referencia:
  dos grafos (assets + exploración), planner→worker, findings con evidencia,
  frenos y aprobación. También 14 playbooks (AGPL-3.0).
- [ARTEX Arsenal Kit](https://github.com/JoasASantos/artex-arsenal-kit) (Joas A
  Santos) — 29 playbooks de web/API, bug bounty, cloud, AD, RE, C2… (MIT).
- [TALOS](https://github.com/axelrdz-4766/TALOS) — metodología hecho-vs-intención,
  evidencia por efecto, dead-ends, fingerprint-antes-de-explotar, boards de
  privesc y métricas tiempo-a-foothold (PolyForm Noncommercial).
- [HexStrike AI](https://github.com/0x4m4/hexstrike-ai) (OTT Cybersecurity) —
  workflows de bug bounty/CTF/cloud, *parameter intelligence* por herramienta y la
  amplitud de catálogo (binario/cloud/forense) — solo las ideas/secuencias, no su
  servidor de ejecución (MIT).
- [claude-red](https://github.com/SnailSploit/claude-red) — 79 playbooks
  `offensive-*` por clase de vulnerabilidad (MIT).
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) —
  base de conocimiento del escáner SAST incluido (MIT).

**Herramientas (se reutiliza la suite de Kali Linux):** nmap, httpx, nuclei,
ffuf/feroxbuster/gobuster, subfinder/amass, whatweb/wafw00f, sqlmap, dalfox,
wpscan, hydra/john/hashcat, netexec/impacket, searchsploit, bbot, y las de
binario/cloud/forense/OSINT del catálogo (`huitz doctor`). HUITZ orquesta estas
herramientas; el crédito de cada una es de sus autores.

El detalle de licencias por skill está en
[`skills/library/CREDITS.md`](skills/library/CREDITS.md); cada `SKILL.md` conserva
las atribuciones de terceros.

## Licencia

Código de HUITZ: pendiente de definir por el autor. Las skills están en
`skills/library/`; su licencia efectiva como colección es **AGPL-3.0** por incluir
los playbooks de ARTEX (ver `skills/library/LICENSE` y `CREDITS.md`). Los playbooks
de claude-red conservan su **MIT**.
