#!/usr/bin/env python3
"""
sast_audit.py — Auditor SAST ligero para Java / JavaScript(TS) / Python / PHP / Go.

Carga una base de conocimiento de seguridad ofensiva (offsec_kb.json) y un
ruleset (sast_rules.json), recorre el codigo fuente y reporta usos de sinks
vulnerables con su CWE, severidad, ubicacion y remediacion.

Solo stdlib. Uso:
    python3 sast_audit.py <ruta> [opciones]

Ejemplos:
    python3 sast_audit.py ./miapp
    python3 sast_audit.py ./src --format sarif -o resultados.sarif
    python3 sast_audit.py . --min-severity high --confidence medium

Diseno: escaner basado en patrones (grep con contexto), no analisis de flujo
de datos completo. Produce hallazgos que un humano revisa. Falsos positivos
esperables en reglas de baja confianza (marcadas). Suprime una linea con un
comentario que contenga `nosast` o `nosec`.
"""
import argparse, json, os, re, sys, hashlib, datetime

EXT_LANG = {
    ".py": "python",
    ".js": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mjs": "js", ".cjs": "js",
    ".java": "java",
    ".php": "php", ".php5": "php", ".phtml": "php", ".inc": "php",
    ".go": "go",
}
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "env", "__pycache__",
             "dist", "build", "target", "vendor", ".tox", "site-packages",
             ".mypy_cache", ".pytest_cache", "bower_components", ".next", "out"}
# markers de comentario de linea por lenguaje (pueden ser varios)
LINE_COMMENT = {"python": ["#"], "js": ["//"], "java": ["//"],
                "php": ["//", "#"], "go": ["//"]}
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
CONF_RANK = {"high": 3, "medium": 2, "low": 1}

COLORS = {"critical": "\033[1;31m", "high": "\033[31m", "medium": "\033[33m",
          "low": "\033[36m", "info": "\033[37m", "reset": "\033[0m",
          "dim": "\033[2m", "bold": "\033[1m", "grn": "\033[32m"}


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def find_default(name, explicit):
    if explicit:
        return explicit
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (os.path.join(here, name), name):
        if os.path.exists(cand):
            return cand
    return None


def build_kb_index(kb):
    """category_id -> {name, cwe, severity, safe_pattern, owasp}"""
    idx = {}
    for c in kb.get("categories", []):
        idx[c["id"]] = {
            "name": c["name"],
            "cwe": c.get("cwe", []),
            "severity": c.get("severity", "info"),
            "safe_pattern": c.get("safe_pattern"),
            "owasp": c.get("owasp"),
        }
    return idx


def compile_rules(ruleset, kb_idx):
    compiled = []
    taint = {lang: [re.compile(p) for p in pats]
             for lang, pats in ruleset.get("taint_sources", {}).items()}
    for r in ruleset["rules"]:
        try:
            rx = re.compile(r["pattern"])
        except re.error as e:
            print(f"[!] Regla {r['id']} con regex invalida, omitida: {e}", file=sys.stderr)
            continue
        meta = kb_idx.get(r["category_id"], {})
        compiled.append({
            "id": r["id"],
            "category_id": r["category_id"],
            "category": meta.get("name", r["category_id"]),
            "langs": set(r["langs"]),
            "regex": rx,
            "confidence": r.get("confidence", "medium"),
            "uses_taint": bool(r.get("sources")),
            "message": r.get("message", ""),
            "cwe": meta.get("cwe", []),
            "severity": meta.get("severity", "info"),
            "safe_pattern": meta.get("safe_pattern"),
            "owasp": meta.get("owasp"),
        })
    return compiled, taint


def iter_files(paths, extra_skip):
    skip = SKIP_DIRS | set(extra_skip or [])
    for p in paths:
        if os.path.isfile(p):
            if os.path.splitext(p)[1].lower() in EXT_LANG:
                yield p
            continue
        for root, dirs, files in os.walk(p):
            dirs[:] = [d for d in dirs if d not in skip and not d.startswith(".")]
            for fn in files:
                if os.path.splitext(fn)[1].lower() in EXT_LANG:
                    yield os.path.join(root, fn)


def comment_cut(line, lang):
    """Indice donde empieza un comentario de linea fuera de comillas; -1 si no hay.
    Heuristica sencilla: ignora el marcador si aparece dentro de un string."""
    markers = LINE_COMMENT[lang]
    in_s = None
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_s:
            if ch == "\\":
                i += 2
                continue
            if ch == in_s:
                in_s = None
        else:
            if ch in "\"'`":
                in_s = ch
            elif any(line.startswith(mk, i) for mk in markers):
                return i
        i += 1
    return -1


def scan_file(path, lang, rules, taint, args):
    findings = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except OSError:
        return findings
    taint_rx = taint.get(lang, [])
    for lineno, raw in enumerate(lines, 1):
        line = raw.rstrip("\n")
        low = line.lower()
        if "nosast" in low or "nosec" in low:
            continue
        cut = comment_cut(line, lang)
        for rule in rules:
            if lang not in rule["langs"]:
                continue
            m = rule["regex"].search(line)
            if not m:
                continue
            if cut != -1 and m.start() >= cut:
                continue  # dentro de un comentario de linea
            conf = rule["confidence"]
            tainted = False
            if rule["uses_taint"]:
                tainted = any(t.search(line) for t in taint_rx)
                if tainted and conf != "high":
                    conf = {"low": "medium", "medium": "high"}[conf]
            findings.append({
                "rule_id": rule["id"],
                "category": rule["category"],
                "category_id": rule["category_id"],
                "cwe": rule["cwe"],
                "owasp": rule["owasp"],
                "severity": rule["severity"],
                "confidence": conf,
                "tainted": tainted,
                "message": rule["message"],
                "safe_pattern": rule["safe_pattern"],
                "file": path,
                "line": lineno,
                "col": m.start() + 1,
                "code": line.strip()[:200],
            })
    return findings


def passes(f, args):
    if SEV_RANK.get(f["severity"], 0) < SEV_RANK.get(args.min_severity, 0):
        return False
    if CONF_RANK.get(f["confidence"], 0) < CONF_RANK.get(args.confidence, 0):
        return False
    return True


def report_text(findings, stats, args):
    use_color = sys.stdout.isatty() and not args.no_color
    def c(key, s):
        return f"{COLORS[key]}{s}{COLORS['reset']}" if use_color else s
    out = []
    by_sev = {}
    for f in findings:
        by_sev.setdefault(f["severity"], []).append(f)
    order = sorted(by_sev, key=lambda s: -SEV_RANK.get(s, 0))
    for sev in order:
        items = sorted(by_sev[sev], key=lambda x: (x["file"], x["line"]))
        out.append("")
        out.append(c(sev, f"── {sev.upper()} ({len(items)}) " + "─" * 40))
        for f in items:
            cwe = ",".join(f["cwe"]) or "-"
            flag = c("grn", " [taint]") if f["tainted"] else ""
            out.append(f"{c(sev, '●')} {c('bold', f['category'])} {c('dim', '('+cwe+')')} "
                       f"· conf={f['confidence']}{flag}")
            out.append(f"  {c('dim', f['file']+':'+str(f['line'])+':'+str(f['col']))}  [{f['rule_id']}]")
            out.append(f"  {f['message']}")
            out.append(f"  {c('dim', '> '+f['code'])}")
            for n, stp in enumerate(f.get("trace") or [], 1):
                loc = f"{os.path.basename(stp['file'])}:{stp['line']}"
                note = stp["note"][:110]
                out.append("  " + c("dim", f"   {n}. {loc:<28} {note}"))
            if f.get("safe_pattern") and args.show_fix:
                out.append(f"  {c('grn', 'fix: ')}{c('dim', f['safe_pattern'])}")
            out.append("")
    out.append(c("bold", "═" * 60))
    summ = "  ".join(f"{c(s, s)}:{stats['sev'].get(s,0)}"
                     for s in ["critical", "high", "medium", "low"])
    out.append(f"Resumen: {summ}")
    out.append(f"Archivos escaneados: {stats['files']}  ·  Hallazgos: {len(findings)}  "
               f"·  Reglas: {stats['rules']}")
    out.append(c("dim", "Nota: las reglas de baja confianza pueden dar falsos positivos; "
                        "revisa el flujo de datos. Fuente KB: PayloadsAllTheThings."))
    return "\n".join(out)


def report_json(findings, stats):
    return json.dumps({
        "tool": "sast_audit",
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "stats": stats,
        "findings": findings,
    }, ensure_ascii=False, indent=2)


def report_sarif(findings, stats, kb_idx):
    rule_meta = {}
    results = []
    for f in findings:
        rid = f["rule_id"]
        if rid not in rule_meta:
            rule_meta[rid] = {
                "id": rid,
                "name": f["category"],
                "shortDescription": {"text": f"{f['category']} ({f['message']})"},
                "properties": {
                    "cwe": f["cwe"], "owasp": f["owasp"],
                    "security-severity": {"critical": "9.0", "high": "7.5",
                                          "medium": "5.0", "low": "3.0",
                                          "info": "1.0"}.get(f["severity"], "1.0"),
                    "tags": ["security"] + f["cwe"],
                },
                "help": {"text": f.get("safe_pattern") or ""},
            }
        sarif_level = {"critical": "error", "high": "error", "medium": "warning",
                       "low": "note", "info": "note"}.get(f["severity"], "note")
        flows = {}
        if f.get("trace"):
            flows = {"codeFlows": [{"threadFlows": [{"locations": [
                {"location": {"physicalLocation": {
                    "artifactLocation": {"uri": stp["file"].replace(os.sep, "/")},
                    "region": {"startLine": stp["line"]}},
                    "message": {"text": stp["note"]}}} for stp in f["trace"]]}]}]}
        results.append({
            **flows,
            "ruleId": rid,
            "level": sarif_level,
            "message": {"text": f"{f['message']} [{','.join(f['cwe']) or '-'}] "
                               f"confianza={f['confidence']}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"].replace(os.sep, "/")},
                "region": {"startLine": f["line"], "startColumn": f["col"],
                           "snippet": {"text": f["code"]}},
            }}],
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "sast_audit",
                "informationUri": "https://swisskyrepo.github.io/PayloadsAllTheThings/",
                "version": "1.0",
                "rules": list(rule_meta.values()),
            }},
            "results": results,
        }],
    }, ensure_ascii=False, indent=2)


def main():
    ap = argparse.ArgumentParser(description="Auditor SAST ligero (Java, JS/TS, Python, PHP, Go) basado en KB.")
    ap.add_argument("paths", nargs="*", help="Archivos o directorios a escanear")
    ap.add_argument("--files-from", metavar="ARCHIVO",
                    help="Leer rutas (separadas por salto de linea o NUL) de un archivo, o '-' para stdin")
    ap.add_argument("--quiet", action="store_true",
                    help="No imprimir nada si no hay hallazgos (util en hooks)")
    ap.add_argument("--kb", help="Ruta a offsec_kb.json")
    ap.add_argument("--rules", help="Ruta a sast_rules.json")
    ap.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    ap.add_argument("-o", "--output", help="Archivo de salida (por defecto stdout)")
    ap.add_argument("--min-severity", choices=["info", "low", "medium", "high", "critical"],
                    default="low")
    ap.add_argument("--confidence", choices=["low", "medium", "high"], default="low",
                    help="Confianza minima a reportar")
    ap.add_argument("--exclude", nargs="*", default=[], help="Nombres de directorios extra a omitir")
    ap.add_argument("--show-fix", action="store_true", help="Incluir remediacion en salida de texto")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("--taint", action="store_true",
                    help="Java: anadir analisis de flujo de datos (requiere tree-sitter; ver java_taint.py)")
    ap.add_argument("--lib", nargs="*", default=[], metavar="RUTA",
                    help="Con --taint: fuentes de librerias (carpetas o *-sources.jar) a seguir")
    ap.add_argument("--fail-on", choices=["none", "low", "medium", "high", "critical"],
                    default="none", help="Codigo de salida !=0 si hay hallazgos >= severidad")
    args = ap.parse_args()

    if args.files_from:
        raw = sys.stdin.read() if args.files_from == "-" else open(args.files_from, encoding="utf-8").read()
        args.paths += [x for x in re.split(r"[\0\n]", raw) if x.strip()]
        if not args.paths:
            sys.exit(0)
    if not args.paths:
        ap.error("indica al menos una ruta o usa --files-from")

    kb_path = find_default("offsec_kb.json", args.kb)
    rules_path = find_default("sast_rules.json", args.rules)
    if not kb_path or not rules_path:
        print("[!] No encuentro offsec_kb.json o sast_rules.json. "
              "Usa --kb y --rules.", file=sys.stderr)
        sys.exit(2)

    kb_idx = build_kb_index(load_json(kb_path))
    rules, taint = compile_rules(load_json(rules_path), kb_idx)

    all_findings, nfiles = [], 0
    for path in iter_files(args.paths, args.exclude):
        lang = EXT_LANG[os.path.splitext(path)[1].lower()]
        nfiles += 1
        all_findings.extend(scan_file(path, lang, rules, taint, args))

    if args.taint:
        try:
            import java_taint
        except ImportError:
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            import java_taint
        if not java_taint.available():
            print("[!] --taint requiere: pip install tree-sitter tree-sitter-java", file=sys.stderr)
            sys.exit(2)
        tfind, _ = java_taint.analyze_paths(args.paths, kb_idx, extra_skip=args.exclude, lib=args.lib)
        # el hallazgo con flujo confirmado sustituye al de patron en la misma linea y categoria
        confirmed = {(os.path.abspath(f["file"]), f["line"], f["category_id"]) for f in tfind}
        all_findings = [f for f in all_findings
                        if (os.path.abspath(f["file"]), f["line"], f["category_id"]) not in confirmed] + tfind

    findings = [f for f in all_findings if passes(f, args)]
    # dedup
    seen, uniq = set(), []
    for f in findings:
        k = (f["file"], f["line"], f["rule_id"])
        if k not in seen:
            seen.add(k); uniq.append(f)
    findings = sorted(uniq, key=lambda x: (-SEV_RANK.get(x["severity"], 0), x["file"], x["line"]))

    stats = {"files": nfiles, "rules": len(rules), "total": len(findings),
             "sev": {}}
    for f in findings:
        stats["sev"][f["severity"]] = stats["sev"].get(f["severity"], 0) + 1

    if args.format == "text":
        text = report_text(findings, stats, args)
    elif args.format == "json":
        text = report_json(findings, stats)
    else:
        text = report_sarif(findings, stats, kb_idx)

    if args.quiet and not findings and not args.output:
        pass
    elif args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text)
        print(f"[+] {len(findings)} hallazgos -> {args.output}", file=sys.stderr)
    else:
        print(text)

    if args.fail_on != "none":
        thr = SEV_RANK[args.fail_on]
        if any(SEV_RANK.get(f["severity"], 0) >= thr for f in findings):
            sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
