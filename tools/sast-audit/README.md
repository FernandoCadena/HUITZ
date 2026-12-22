# sast-audit — Auditor SAST basado en KB de seguridad ofensiva

Escáner estático para **Java, JavaScript/TypeScript, Python, PHP y Go**. Detecta usos de
*sinks* vulnerables y los reporta con CWE, severidad, confianza y remediación. La base de
conocimiento (`offsec_kb.json`) se deriva de PayloadsAllTheThings (licencia MIT).

Requisitos: Python 3.8+ (sin dependencias). Git para el hook. Opcionales: Semgrep,
tree-sitter para el taint tracking de Java (Python 3.10+), y WeasyPrint o un navegador
Chromium para el PDF.

## Contenido

```
sast-audit/
├── sast_audit.py                  Motor + CLI (texto / JSON / SARIF)
├── sast_rules.json                74 reglas regex por lenguaje
├── offsec_kb.json                 Base de conocimiento (63 categorías)
├── hooks/
│   ├── pre-commit                 Hook nativo de git (bloquea hallazgos ≥ high)
│   └── install_hook.sh            Instalador del hook
├── .pre-commit-hooks.yaml         Definición para el framework pre-commit
├── pre-commit-config.example.yaml Ejemplo de configuración
├── sast_report.py                 Reporte HTML/PDF a partir del JSON del escáner
├── java_taint.py                  Taint tracking interprocedural para Java (usa tree-sitter)
├── java_taint_spec.json           Fuentes, sinks y sanitizadores del análisis de taint
├── requirements-taint.txt         Dependencias opcionales de java_taint.py
├── semgrep/semgrep-offsec.yml     74 reglas regex + 31 reglas taint para Semgrep
├── kb/                            Vistas de la KB (sinks, firmas de hunting, navegador HTML)
└── tests/                         Fixtures + run_tests.sh y run_taint_tests.py
```

## 1. Escáner

```bash
python3 sast_audit.py ./miapp --show-fix            # texto con remediación
python3 sast_audit.py . --min-severity high         # solo high/critical
python3 sast_audit.py . --confidence medium         # descarta baja confianza
python3 sast_audit.py . --format sarif -o out.sarif # GitHub Code Scanning, DefectDojo
python3 sast_audit.py . --format json -o out.json
python3 sast_audit.py . --fail-on high              # exit 1 si hay hallazgos ≥ high
python3 sast_audit.py . --exclude tests migrations  # omitir directorios
git diff --name-only -z | python3 sast_audit.py --files-from -   # lista por stdin
```

Extensiones: `.py` · `.js .jsx .ts .tsx .mjs .cjs` · `.java` · `.php .php5 .phtml .inc` · `.go`.
Se omiten `node_modules`, `venv`, `vendor`, `target`, `dist`, etc.

Códigos de salida: `0` sin hallazgos que superen `--fail-on`, `1` los hay, `2` error de uso.

Falsos positivos: se ignoran comentarios de línea, y cualquier línea con `nosast` o `nosec`
queda suprimida. Las reglas con *taint-lite* suben de confianza (marca `[taint]`) cuando la
entrada de usuario aparece en la misma línea que el sink.

## 2. Hook de pre-commit

Bloquea el commit si los archivos en *stage* tienen hallazgos de severidad ≥ high y
confianza ≥ medium.

**Hook nativo de git:**

```bash
sh hooks/install_hook.sh /ruta/a/tu/repo
```

El instalador respalda un `pre-commit` previo si existe. Variables de entorno:
`SAST_FAIL_ON` (por defecto `high`), `SAST_CONFIDENCE` (`medium`), `SAST_PYTHON`, `SAST_TAINT=1`,
`SAST_HOME`, y `SAST_SKIP=1` para saltarlo una vez (también `git commit --no-verify`).

**Framework pre-commit:** copia `pre-commit-config.example.yaml` a tu
`.pre-commit-config.yaml` y ajusta la ruta a `sast_audit.py`.

Nota: el hook analiza el archivo tal como está en disco, no el contenido exacto en *stage*.

## 3. Semgrep (seguimiento de taint real)

```bash
pip install semgrep
semgrep scan --config semgrep/semgrep-offsec.yml ./miapp
semgrep scan --config semgrep/semgrep-offsec.yml --sarif -o semgrep.sarif ./miapp
```

- `offsec.regex.*` — las mismas 74 reglas del motor propio.
- `offsec.taint.*` — 31 reglas *source → sink* que siguen la entrada de usuario entre
  líneas y variables dentro de una función (Semgrep OSS no cruza funciones ni archivos).
  Fuentes: parámetros del request (Flask, Express, Servlet, superglobales PHP, net/http).

Supresión en Semgrep: comentario `nosemgrep` en la línea.

## 4. Taint tracking interprocedural para Java

`java_taint.py` sigue el dato desde una fuente hasta un sink, aunque pase por variables,
concatenaciones, campos, colecciones, otros métodos, otras clases u otros archivos, y muestra
la ruta completa.

```bash
pip install -r requirements-taint.txt            # tree-sitter + tree-sitter-java
python3 java_taint.py ./miapp                    # solo flujo de datos
python3 java_taint.py ./miapp --lib deps-src/ lib-1.0-sources.jar   # seguir el flujo dentro de librerías
python3 sast_audit.py ./miapp --taint            # patrones + flujo de datos, sin duplicados
python3 java_taint.py ./miapp --format sarif -o taint.sarif   # incluye la ruta (codeFlows)
python3 tests/run_taint_tests.py                 # verificación (59 casos + rutas + librerías)
```

### Cómo funciona

- **AST real** con tree-sitter (records, `var`, text blocks, switch con flechas, lambdas).
- **Dentro del método**, sensible al flujo: asignaciones, ramas, bucles con `break`/`continue`,
  `switch` con caída entre casos, try/catch; el código tras `return`/`throw` no se analiza.
- **Entre métodos**: un resumen paramétrico por método (qué parámetros y campos llegan al
  retorno, a un sink o a otro campo; qué campos sobrescribe siempre; qué valida), calculado
  hasta punto fijo en dos fases.

**Resolución de llamadas**

- Jerarquía de clases: interfaces, clases abstractas, clases anónimas, métodos y campos
  heredados, `super.m()` y `super(...)`. Los nombres se resuelven por paquete, imports y anidamiento.
- Tipo exacto cuando se conoce: `Formatter f = new SafeFormatter()`, campos `final`.
- Inyección de dependencias: `@Qualifier`, `@Resource(name=)`, `@Named`, nombre del campo igual
  al del bean, métodos `@Bean`, parámetros de constructor con `@Qualifier` y `<bean>`/`<property ref>`
  de los XML de Spring que haya en la ruta analizada.
- Reflexión con nombres constantes: `Class.forName("x.Y")`, `getMethod("m")`, `invoke`, `newInstance`.
- Proxies dinámicos: una llamada sobre `Proxy.newProxyInstance(.., handler)` va a `handler.invoke()`.
- Librerías: con `--lib` se analizan sus fuentes (carpetas o `*-sources.jar`) para seguir el flujo
  a través de ellas; no se reportan los flujos que nacen dentro de la librería.

**Sensibilidad al contexto**

- El resumen depende de qué argumento llega contaminado en cada llamada.
- Si la llamada pasa constantes, el método se re-analiza con ese valor: enteros, booleanos,
  cadenas, caracteres y constantes de enum (`render(q, "html")`, `byMode(q, Mode.RAW)`), incluidas
  constantes `static final` y operaciones simples sobre ellas (`"ABC".charAt(1)`, `equals`).
- Un `switch` o `if` sobre un valor constante solo ejecuta la rama que corresponde.

**Campos**

- Rutas de acceso de hasta tres niveles (`a.b.c`), también a través de getters
  (`c.getAddress().setCity(q)` y luego `c.getAddress().getCity()`).
- Por objeto: `a.setName(q)` no contamina `b.getName()`, y un objeto recién creado no hereda nada.
- Un setter que siempre sobrescribe limpia el valor anterior; uno condicional no.
- A nivel de clase solo para el propio objeto entre sus métodos (un servlet que guarda un dato en
  un campo y lo usa en otro método) y para objetos de procedencia desconocida (recibidos o
  guardados en un campo). La ruta mostrada incluye dónde se guardó el dato y dónde se usa.

**Colecciones**

- Mapas, `Properties` y atributos por clave constante: `m.put("a", q)` no contamina `m.get("b")`.
- Listas por posición mientras se construyen con `add`/`set`/`remove(i)`/`get(i)`; arrays por índice.
- Atributos de sesión por nombre, entre métodos y clases.
- Con clave o índice no constante, o al recorrer la colección, se considera el contenido entero.

**Validaciones** (además de los sanitizadores del spec)

- `x.matches("regex")`, `Pattern.matches`, `PATRON.matcher(x).matches()` cuando la regex solo
  admite caracteres inofensivos (una regex como `.*` no cuenta).
- Listas blancas: `PERMITIDOS.contains(x)`; comparación con constantes: `"asc".equals(x)`,
  `case "list":`, `x == Modo.A`; `Enum.valueOf(x)`; `StringUtils.isNumeric(x)` y similares.
- Rutas: `f.getCanonicalPath().startsWith(base)`, `path.normalize().startsWith(..)`, `x.contains("..")`.
- URLs: `url.startsWith("https://host/")`, `HOSTS.contains(uri.getHost())`.
- Validadores propios del proyecto: métodos que devuelven `boolean` o que lanzan excepción,
  y `Assert.isTrue` / `Preconditions.checkArgument`.
- La validación vale en la rama donde se cumple y se pierde si la variable se reasigna.

**Sanitizadores por origen**: `escapeHtml4(q) + titulo` sigue contando como escapado aunque se
concatene con otros valores. `escapeHtml4` protege de XSS pero no de path traversal.

**Sinks de archivos en el uso**, no en la construcción de la ruta: `new File(base, x)` propaga y
el hallazgo se reporta al abrir, leer, escribir o borrar, de modo que una comprobación de ruta
canónica intermedia cuenta. Cada variable se reporta una vez por categoría, en su primer sink.

Fuentes, sinks y sanitizadores se configuran en `java_taint_spec.json`.

### Medición

| Prueba | Resultado |
|---|---|
| Casos propios (`tests/run_taint_tests.py`) | 59 de 59, sin falsos positivos |
| OWASP Benchmark 1.2, 1,572 casos de inyección | 100 % de vulnerables detectados, 0 % de seguros marcados |
| WebGoat (452 archivos, Spring) | unos 8 segundos, sin errores, 46 hallazgos |

El resultado sobre OWASP Benchmark hay que leerlo con cautela: es una colección sintética y
varias funciones (mapas por clave, listas por posición, `switch` sobre constantes) se
implementaron mirando precisamente sus trampas. No predice la precisión sobre código real; en
WebGoat no se ha medido la tasa de falsos positivos.

### Limitaciones

- **Heurísticas de validación**: pueden ocultar un hallazgo real. Una lista blanca se reconoce
  por el tipo del receptor o por su nombre (`allowed`, `valid`, `hosts`...); comparar con una
  constante o superar una regex restrictiva se toma como validación para todas las categorías.
- **Nivel de clase**: para el propio objeto entre sus métodos y para objetos de procedencia
  desconocida no se distinguen instancias.
- **Rutas de acceso**: tres niveles; los parámetros de tipo objeto se tratan como un todo.
- **Colecciones**: `Set`, colas y streams se tratan como un todo; listas y mapas solo con
  índices o claves constantes.
- **Persistencia**: lo guardado en base de datos, archivos o caché no se sigue (sí la sesión,
  por nombre de atributo constante).
- **Resolución**: reflexión solo con nombres constantes; inyección solo con los mecanismos
  listados; sin `--lib`, los métodos de librería propagan argumentos al retorno. Las lambdas
  pasadas como interfaces funcionales del proyecto no se resuelven.
- **Un hallazgo por variable y categoría**: usos posteriores del mismo dato no se repiten.
- En el hook (`SAST_TAINT=1`) solo ve los archivos en *stage*; para flujos entre archivos,
  ejecútalo sobre el proyecto completo en CI.

## 5. Reporte en PDF

`sast_report.py` convierte la salida JSON del escáner en un reporte para compartir.

```bash
python3 sast_audit.py ./miapp --taint --format json -o resultado.json
python3 sast_report.py resultado.json --title "Mi App" -o reporte.pdf

python3 sast_report.py resultado.json -o reporte.html                 # solo HTML
python3 sast_report.py resultado.json --min-severity high --confidence medium -o reporte.pdf
python3 sast_report.py resultado.json --summary-only -o resumen.pdf   # sin el detalle
python3 sast_report.py resultado.json --max-detail 50 -o reporte.pdf  # detallar los 50 más graves
```

Contenido: portada con resumen por severidad, hallazgos por tipo de vulnerabilidad y CWE,
archivos con más hallazgos, detalle de cada hallazgo (ubicación, código, ruta del dato y cómo
corregirlo) y un anexo de metodología y limitaciones. Incluye commit y rama si el código
analizado es un repositorio git (`--repo` para indicarlo a mano).

El HTML se genera solo con la librería estándar. Para el PDF se usa el primer motor disponible:

1. **WeasyPrint** (`pip install weasyprint`; necesita la librería Pango del sistema).
2. **Chrome, Chromium o Edge** en modo headless, si hay alguno instalado.

Si no hay ninguno, el script deja el HTML y termina con código 3; ese HTML se puede imprimir a
PDF desde cualquier navegador. `--engine weasyprint|browser` fuerza un motor y `--keep-html`
conserva el HTML junto al PDF.

El reporte muestra la ruta absoluta del código analizado y fragmentos del código fuente:
revísalo antes de enviarlo fuera del equipo.

## 6. CI (GitHub Actions)

```yaml
- run: python3 sast_audit.py . --format sarif -o sast.sarif --fail-on high
- uses: github/codeql-action/upload-sarif@v3
  with: { sarif_file: sast.sarif }
```

## Limitaciones del escáner por patrones

- El motor propio trabaja **por patrones de línea**: no sigue variables entre líneas ni
  funciones. Sirve para triage rápido y gating; los hallazgos requieren revisión humana.
- No detecta comentarios de bloque (`/* */`, docstrings): un sink mencionado ahí se reporta.
- Las reglas `low` (PRNG, secretos, peticiones salientes) son ruidosas por diseño; por eso
  el hook exige confianza ≥ medium.
- Las reglas taint de Semgrep cubren los frameworks más comunes; añade tus propias fuentes
  y sanitizadores si usas otros.

## Extender

Añade entradas en `sast_rules.json`: `id`, `category_id` (debe existir en `offsec_kb.json`),
`langs`, `pattern` (regex de Python), `confidence`, `message` y, opcional, `sources: true`.
La CWE, severidad y remediación se heredan de la KB.

Verificación: `sh tests/run_tests.sh`
