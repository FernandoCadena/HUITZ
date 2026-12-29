package report

import (
	"fmt"
	"html"
	"strings"

	"github.com/fernandocadena/huitz/internal/brand"
	"github.com/fernandocadena/huitz/internal/domain"
)

// HTML renders the engagement report as a single self-contained HTML document
// (inline CSS, no external assets, no scripts) in the HUITZ palette. Every
// dynamic value is HTML-escaped. Safe to open offline, print, or save as PDF.
func (m *Model) HTML() string {
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	esc := html.EscapeString

	jade := "#" + brand.Palette.Jade
	gold := "#" + brand.Palette.Gold
	obsidian := "#" + brand.Palette.Obsidian
	smoke := "#" + brand.Palette.Smoke

	p("<!DOCTYPE html>\n<html lang=\"es\"><head><meta charset=\"utf-8\">")
	p("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">")
	p("<title>%s — Informe %s</title>\n", esc(m.Company.Name), brand.Name)
	p(`<style>
:root{--jade:%s;--gold:%s;--obsidian:%s;--smoke:%s}
*{box-sizing:border-box}
body{margin:0;background:#0f1216;color:#e7ecf2;font:15px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}
.wrap{max-width:900px;margin:0 auto;padding:40px 28px 80px}
header{border-bottom:2px solid var(--jade);padding-bottom:18px;margin-bottom:28px}
h1{margin:0 0 6px;font-size:26px}
h2{margin:36px 0 14px;font-size:20px;color:var(--jade);border-top:1px solid #222a33;padding-top:22px}
h3{margin:26px 0 8px;font-size:17px}
.sub{color:var(--smoke);font-size:13px}
.brandmark{color:var(--jade);font-weight:700;letter-spacing:.14em}
table{width:100%%;border-collapse:collapse;margin:10px 0;font-size:13px}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid #222a33;vertical-align:top}
th{color:var(--smoke);font-weight:600;text-transform:uppercase;font-size:11px;letter-spacing:.06em}
code,pre{font-family:"SF Mono",ui-monospace,Menlo,Consolas,monospace}
code{background:#1a2027;padding:1px 5px;border-radius:4px;font-size:12px;color:#cfe}
pre{background:#11161b;border:1px solid #222a33;border-radius:8px;padding:12px 14px;overflow:auto;font-size:12px;color:#b9c6d2;white-space:pre-wrap;word-break:break-word}
.kpis{display:flex;flex-wrap:wrap;gap:12px;margin:14px 0}
.kpi{background:#141a20;border:1px solid #222a33;border-radius:10px;padding:12px 16px;min-width:140px}
.kpi .n{font-size:24px;font-weight:700}
.kpi .l{color:var(--smoke);font-size:12px}
.finding{background:#12171d;border:1px solid #222a33;border-left-width:4px;border-radius:10px;padding:4px 18px 14px;margin:16px 0}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.04em}
.sev-critical{border-left-color:#ff4d4f}.sev-high{border-left-color:#ff7a45}.sev-medium{border-left-color:var(--gold)}.sev-low{border-left-color:var(--jade)}.sev-info{border-left-color:var(--smoke)}
.b-critical{background:#ff4d4f;color:#fff}.b-high{background:#ff7a45;color:#201000}.b-medium{background:var(--gold);color:#201700}.b-low{background:var(--jade);color:#002018}.b-info{background:#2a333d;color:#cdd6df}
.ok{color:var(--jade);font-weight:700}.bad{color:#ff6b6b;font-weight:700}
.muted{color:var(--smoke)}
footer{margin-top:40px;padding-top:18px;border-top:1px solid #222a33;color:var(--smoke);font-size:12px}
@media print{body{background:#fff;color:#111}.finding,.kpi,pre{background:#fff;border-color:#ccc}h2{color:#0a7}code{background:#f0f0f0;color:#063}}
</style></head><body><div class="wrap">`, jade, gold, obsidian, smoke)

	// Header.
	p("<header><div class=\"brandmark\">%s · %s</div>", brand.Name, esc(brand.Descriptor))
	p("<h1>%s — Informe de pentesting</h1>", esc(m.Company.Name))
	p("<div class=\"sub\">Generado %s UTC · %s %s</div></header>",
		m.GeneratedAt.Format("2006-01-02 15:04"), brand.Name, esc(m.Version))

	// KPIs.
	p("<h2>Resumen ejecutivo</h2><div class=\"kpis\">")
	p("<div class=\"kpi\"><div class=\"n\">%d</div><div class=\"l\">Hallazgos abiertos</div></div>", m.OpenCount)
	for _, s := range []domain.Severity{domain.SevCritical, domain.SevHigh, domain.SevMedium} {
		if n := m.SeverityCounts[s]; n > 0 {
			p("<div class=\"kpi\"><div class=\"n\">%d</div><div class=\"l\">%s</div></div>", n, esc(string(s)))
		}
	}
	p("<div class=\"kpi\"><div class=\"n\">%d/%d</div><div class=\"l\">Superficies exploradas</div></div>", m.Coverage.Covered, m.Coverage.Total)
	if m.Integrity != nil {
		cls, label := "ok", "íntegra"
		if !m.Integrity.OK {
			cls, label = "bad", "alterada"
		}
		p("<div class=\"kpi\"><div class=\"n %s\">%s</div><div class=\"l\">Evidencia (%d reg.)</div></div>", cls, label, m.Integrity.Records)
	}
	p("</div>")

	// Scope.
	p("<h2>Alcance autorizado</h2>")
	if len(m.Scope) == 0 {
		p("<p class=\"muted\">Sin reglas de alcance registradas.</p>")
	} else {
		p("<table><tr><th>Tipo</th><th>Valor</th><th>Nota</th></tr>")
		for _, s := range m.Scope {
			note := s.Note
			if note == "" {
				note = "—"
			}
			p("<tr><td>%s</td><td><code>%s</code></td><td>%s</td></tr>", esc(s.Kind), esc(s.Value), esc(note))
		}
		p("</table><p class=\"muted\">Loopback, enlace-local y metadata de nube quedan siempre fuera de alcance, aun si una regla las incluyera.</p>")
	}

	// Findings.
	p("<h2>Hallazgos</h2>")
	if len(m.Findings) == 0 {
		p("<p class=\"muted\">No se registraron hallazgos.</p>")
	}
	for i, fv := range m.Findings {
		f := fv.Finding
		sev := string(f.Severity)
		p("<div class=\"finding sev-%s\">", esc(sev))
		p("<h3>%d. <span class=\"badge b-%s\">%s</span> %s</h3>", i+1, esc(sev), esc(strings.ToUpper(sev)), esc(f.Title))
		p("<div class=\"sub\">Estado: %s", esc(string(f.State)))
		if f.CVSS != "" {
			p(" · CVSS: %s", esc(f.CVSS))
		}
		if f.Validates != "" {
			p(" · valida SAST %s", esc(f.Validates))
		}
		if len(fv.Assets) > 0 {
			var vals []string
			for _, a := range fv.Assets {
				vals = append(vals, "<code>"+esc(a.Value)+"</code>")
			}
			p(" · Activos: %s", strings.Join(vals, ", "))
		}
		p("</div>")
		if f.Summary != "" {
			p("<p>%s</p>", esc(f.Summary))
		}
		if f.Evidence != "" {
			p("<p class=\"muted\">Evidencia citada:</p><pre>%s</pre>", esc(clip(f.Evidence, 2000)))
		}
		if f.Remediation != "" {
			p("<p><strong>Remediación:</strong> %s</p>", esc(f.Remediation))
		}
		if len(fv.Commands) > 0 {
			p("<p class=\"muted\">Comandos que lo prueban:</p><ul>")
			for _, c := range fv.Commands {
				p("<li><code>%s</code> <span class=\"muted\">(exit %d, %s)</span></li>", esc(strings.Join(c.Argv, " ")), c.ExitCode, c.Duration.Round(1e6))
			}
			p("</ul>")
		}
		if len(fv.Evidence) > 0 {
			p("<p class=\"muted\">Recibos en el ledger:</p><table><tr><th>Seq</th><th>Tipo</th><th>SHA-256</th><th>Firmado</th></tr>")
			for _, e := range fv.Evidence {
				signed := "<span class=\"muted\">no</span>"
				if e.Signature != "" {
					signed = "<span class=\"ok\">sí</span>"
				}
				p("<tr><td>%d</td><td>%s</td><td><code>%s</code></td><td>%s</td></tr>", e.Seq, esc(string(e.Kind)), esc(shortHash(e.ContentSHA256)), signed)
			}
			p("</table>")
		}
		if len(fv.Retests) > 0 {
			p("<p class=\"muted\">Re-verificación:</p><ul>")
			for _, rt := range fv.Retests {
				note := ""
				if rt.Note != "" {
					note = " — " + esc(firstLine(rt.Note))
				}
				p("<li><code>%s</code> <span class=\"muted\">%s</span>%s</li>", esc(string(rt.Outcome)), rt.CreatedAt.Format("2006-01-02 15:04"), note)
			}
			p("</ul>")
		}
		p("</div>")
	}

	// Coverage.
	p("<h2>Cobertura de exploración</h2>")
	if m.Coverage.Total == 0 {
		p("<p class=\"muted\">Sin frontera de cobertura registrada.</p>")
	} else {
		p("<p>Explorado %d de %d superficies (%d pendientes, %d en curso, %d omitidas).</p>",
			m.Coverage.Covered, m.Coverage.Total, m.Coverage.Pending, m.Coverage.Active, m.Coverage.Skipped)
		if len(m.Coverage.Gaps) > 0 {
			p("<p class=\"muted\">Brechas (pendiente o en curso):</p><ul>")
			for _, g := range m.Coverage.Gaps {
				kind := g.Kind
				if kind == "" {
					kind = "—"
				}
				p("<li>[%s] %s <span class=\"muted\">(%s)</span></li>", esc(kind), esc(g.Label), esc(string(g.Status)))
			}
			p("</ul>")
		}
	}

	// Validated conclusions ("truths").
	if len(m.Conclusions) > 0 {
		p("<h2>Conclusiones validadas</h2>")
		p("<table><tr><th>Fase</th><th>Confianza</th><th>Conclusión</th><th>Base</th></tr>")
		for _, c := range m.Conclusions {
			p("<tr><td>%s</td><td>%s</td><td>%s</td><td class=\"muted\">%s</td></tr>",
				esc(string(c.Phase)), esc(c.Confidence), esc(c.Statement), esc(c.Basis))
		}
		p("</table>")
	}

	// Attack chains (exploitation scenarios).
	if len(m.Chains) > 0 {
		p("<h2>Cadena de ataque</h2>")
		p("<ol>")
		for _, c := range m.Chains {
			d := ""
			if c.Detail != "" {
				d = " — <span class=\"muted\">" + esc(c.Detail) + "</span>"
			}
			p("<li><strong>%s</strong> [%s]%s</li>", esc(c.Label), esc(string(c.Status)), d)
		}
		p("</ol>")
	}

	// Loot harvested (sensitive).
	if len(m.Loot) > 0 {
		p("<h2>Botín (loot) recolectado</h2>")
		p("<p class=\"muted\">Datos sensibles obtenidos dentro del alcance autorizado. Trátalos con cuidado.</p>")
		p("<table><tr><th>Tipo</th><th>Valor</th><th>Origen</th><th>Notas</th></tr>")
		for _, l := range m.Loot {
			p("<tr><td>%s</td><td><code>%s</code></td><td class=\"muted\">%s</td><td class=\"muted\">%s</td></tr>",
				esc(string(l.Kind)), esc(l.Value), esc(l.Source), esc(l.Notes))
		}
		p("</table>")
	}

	// Assets.
	p("<h2>Activos descubiertos</h2>")
	if len(m.Assets) == 0 {
		p("<p class=\"muted\">Sin activos registrados.</p>")
	} else {
		p("<table><tr><th>Tipo</th><th>Valor</th></tr>")
		for _, a := range m.Assets {
			p("<tr><td>%s</td><td><code>%s</code></td></tr>", esc(string(a.Kind)), esc(a.Value))
		}
		p("</table>")
	}

	// Tasks.
	p("<h2>Tareas ejecutadas</h2>")
	if len(m.Tasks) == 0 {
		p("<p class=\"muted\">Sin tareas.</p>")
	} else {
		p("<ul>")
		for _, t := range m.Tasks {
			p("<li><strong>%s</strong> <span class=\"muted\">— %s</span>", esc(firstLine(t.Goal)), esc(string(t.State)))
			if len(t.Skills) > 0 {
				p(" <span class=\"muted\">· skills: %s</span>", esc(strings.Join(t.Skills, ", ")))
			}
			p("</li>")
		}
		p("</ul>")
	}

	// Integrity.
	if m.Integrity != nil {
		p("<h2>Integridad de la evidencia</h2>")
		if m.Integrity.OK {
			p("<p class=\"ok\">La cadena de evidencia verifica correctamente.</p>")
		} else {
			p("<p class=\"bad\">⚠️ La verificación de la cadena de evidencia FALLÓ — la evidencia pudo ser alterada.</p>")
		}
		p("<p class=\"muted\">%d registros · %d firmados · %d tareas con evidencia.</p>", m.Integrity.Records, m.Integrity.Signed, m.Integrity.Tasks)
		if len(m.Integrity.Problems) > 0 {
			p("<ul>")
			for _, pr := range m.Integrity.Problems {
				p("<li class=\"bad\">%s</li>", esc(pr))
			}
			p("</ul>")
		}
	}

	p("<footer>Cada hallazgo está ligado a los comandos y recibos de evidencia que lo sustentan. La cadena es verificable de forma independiente con <code>huitz evidence verify</code>.<br>%s · %s</footer>", brand.Name, esc(brand.Tagline))
	p("</div></body></html>")

	return b.String()
}
