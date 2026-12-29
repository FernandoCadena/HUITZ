package report

import (
	"fmt"
	"strings"

	"github.com/fernandocadena/huitz/internal/brand"
	"github.com/fernandocadena/huitz/internal/domain"
)

// Markdown renders the engagement report as Markdown. It is deterministic and
// self-contained: safe to commit, email, or print.
func (m *Model) Markdown() string {
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }

	p("# %s — Informe de pentesting\n\n", m.Company.Name)
	p("> Generado por %s %s · %s UTC\n\n", brand.Name, m.Version, m.GeneratedAt.Format("2006-01-02 15:04"))

	// Executive summary.
	p("## Resumen ejecutivo\n\n")
	p("- **Hallazgos abiertos:** %d (de %d en total)\n", m.OpenCount, m.Totals())
	p("- **Por severidad (abiertos):** %s\n", severityLine(m.SeverityCounts))
	p("- **Superficies exploradas:** %d de %d (%d pendientes, %d en curso, %d omitidas)\n",
		m.Coverage.Covered, m.Coverage.Total, m.Coverage.Pending, m.Coverage.Active, m.Coverage.Skipped)
	if m.Integrity != nil {
		state := "ÍNTEGRA"
		if !m.Integrity.OK {
			state = "ALTERADA"
		}
		p("- **Cadena de evidencia:** %s · %d registros, %d firmados\n", state, m.Integrity.Records, m.Integrity.Signed)
	}
	p("\n")

	// Scope.
	p("## Alcance autorizado\n\n")
	if len(m.Scope) == 0 {
		p("_Sin reglas de alcance registradas._\n\n")
	} else {
		p("| Tipo | Valor | Nota |\n|------|-------|------|\n")
		for _, s := range m.Scope {
			p("| %s | `%s` | %s |\n", s.Kind, s.Value, mdCell(s.Note))
		}
		p("\n_Las direcciones de loopback, enlace-local y metadata de nube quedan siempre fuera de alcance, aun si una regla las incluyera._\n\n")
	}

	// Findings.
	p("## Hallazgos\n\n")
	if len(m.Findings) == 0 {
		p("_No se registraron hallazgos._\n\n")
	}
	for i, fv := range m.Findings {
		f := fv.Finding
		p("### %d. [%s] %s\n\n", i+1, strings.ToUpper(string(f.Severity)), f.Title)
		p("- **Estado:** %s\n", f.State)
		if f.CVSS != "" {
			p("- **CVSS:** %s\n", f.CVSS)
		}
		if f.Validates != "" {
			p("- **Valida sink SAST:** `%s` (enlace estático↔dinámico)\n", mdCell(f.Validates))
		}
		if len(fv.Assets) > 0 {
			var vals []string
			for _, a := range fv.Assets {
				vals = append(vals, fmt.Sprintf("`%s`", a.Value))
			}
			p("- **Activos afectados:** %s\n", strings.Join(vals, ", "))
		}
		p("\n")
		if f.Summary != "" {
			p("%s\n\n", f.Summary)
		}
		if f.Evidence != "" {
			p("**Evidencia citada:**\n\n```\n%s\n```\n\n", clip(f.Evidence, 2000))
		}
		if f.Remediation != "" {
			p("**Remediación:** %s\n\n", f.Remediation)
		}

		// Receipts: bound commands.
		if len(fv.Commands) > 0 {
			p("**Comandos que lo prueban:**\n\n")
			for _, c := range fv.Commands {
				p("- `%s` (exit %d, %s)\n", strings.Join(c.Argv, " "), c.ExitCode, c.Duration.Round(1e6))
			}
			p("\n")
		}

		// Receipts: evidence ledger records.
		if len(fv.Evidence) > 0 {
			p("**Recibos en el ledger de evidencia:**\n\n")
			p("| Secuencia | Tipo | SHA-256 | Firmado |\n|----------|------|---------|--------|\n")
			for _, e := range fv.Evidence {
				signed := "no"
				if e.Signature != "" {
					signed = "sí"
				}
				p("| %d | %s | `%s` | %s |\n", e.Seq, e.Kind, shortHash(e.ContentSHA256), signed)
			}
			p("\n")
		}

		// Retest history.
		if len(fv.Retests) > 0 {
			p("**Historial de re-verificación:**\n\n")
			for _, rt := range fv.Retests {
				when := rt.CreatedAt.Format("2006-01-02 15:04")
				note := ""
				if rt.Note != "" {
					note = " — " + firstLine(rt.Note)
				}
				p("- `%s` %s%s\n", rt.Outcome, when, note)
			}
			p("\n")
		}
		p("---\n\n")
	}

	// Coverage detail.
	p("## Cobertura de exploración\n\n")
	if m.Coverage.Total == 0 {
		p("_Sin frontera de cobertura registrada._\n\n")
	} else {
		p("Explorado %d de %d superficies.\n\n", m.Coverage.Covered, m.Coverage.Total)
		if len(m.Coverage.Gaps) > 0 {
			p("**Pendiente o en curso (brechas):**\n\n")
			for _, g := range m.Coverage.Gaps {
				kind := g.Kind
				if kind == "" {
					kind = "—"
				}
				p("- [%s] %s (%s)\n", kind, g.Label, g.Status)
			}
			p("\n")
		}
	}

	// Validated conclusions ("truths").
	if len(m.Conclusions) > 0 {
		p("## Conclusiones validadas\n\n")
		p("| Fase | Confianza | Conclusión | Base |\n|---|---|---|---|\n")
		for _, c := range m.Conclusions {
			p("| %s | %s | %s | %s |\n", mdCell(string(c.Phase)), mdCell(c.Confidence), mdCell(c.Statement), mdCell(c.Basis))
		}
		p("\n")
	}

	// Attack chains (exploitation scenarios).
	if len(m.Chains) > 0 {
		p("## Cadena de ataque\n\n")
		for _, c := range m.Chains {
			mark := "•"
			switch c.Status {
			case domain.ChainDone:
				mark = "✓"
			case domain.ChainBlocked:
				mark = "✗"
			}
			p("%d. %s %s", c.Seq, mark, mdCell(c.Label))
			if c.Detail != "" {
				p(" — %s", mdCell(c.Detail))
			}
			p("\n")
		}
		p("\n")
	}

	// Loot harvested (sensitive).
	if len(m.Loot) > 0 {
		p("## Botín (loot) recolectado\n\n")
		p("_Datos sensibles obtenidos dentro del alcance autorizado. Trátalos con cuidado._\n\n")
		p("| Tipo | Valor | Origen | Notas |\n|---|---|---|---|\n")
		for _, l := range m.Loot {
			p("| %s | %s | %s | %s |\n", mdCell(string(l.Kind)), mdCell(l.Value), mdCell(l.Source), mdCell(l.Notes))
		}
		p("\n")
	}

	// Assets.
	p("## Activos descubiertos\n\n")
	if len(m.Assets) == 0 {
		p("_Sin activos registrados._\n\n")
	} else {
		p("| Tipo | Valor |\n|------|-------|\n")
		for _, a := range m.Assets {
			p("| %s | `%s` |\n", a.Kind, a.Value)
		}
		p("\n")
	}

	// Tasks / methodology.
	p("## Tareas ejecutadas\n\n")
	if len(m.Tasks) == 0 {
		p("_Sin tareas._\n\n")
	} else {
		for _, t := range m.Tasks {
			p("- **%s** — estado `%s`", firstLine(t.Goal), t.State)
			if len(t.Skills) > 0 {
				p(" · skills: %s", strings.Join(t.Skills, ", "))
			}
			p("\n")
		}
		p("\n")
	}

	// Integrity statement.
	if m.Integrity != nil {
		p("## Integridad de la evidencia\n\n")
		state := "La cadena de evidencia verifica correctamente."
		if !m.Integrity.OK {
			state = "⚠️ La verificación de la cadena de evidencia FALLÓ — la evidencia pudo ser alterada."
		}
		p("%s\n\n", state)
		p("- Registros: %d\n- Firmados: %d\n- Tareas con evidencia: %d\n", m.Integrity.Records, m.Integrity.Signed, m.Integrity.Tasks)
		if len(m.Integrity.Problems) > 0 {
			p("\n**Problemas detectados:**\n\n")
			for _, pr := range m.Integrity.Problems {
				p("- %s\n", pr)
			}
		}
		p("\n")
	}

	p("---\n\n_Cada hallazgo de este informe está ligado a los comandos y a los recibos de evidencia que lo sustentan. La cadena de evidencia es verificable de forma independiente con `huitz evidence verify`._\n")

	return b.String()
}

// severityLine renders the severity tally most-severe first.
func severityLine(counts map[domain.Severity]int) string {
	order := []domain.Severity{domain.SevCritical, domain.SevHigh, domain.SevMedium, domain.SevLow, domain.SevInfo}
	var parts []string
	for _, s := range order {
		if n := counts[s]; n > 0 {
			parts = append(parts, fmt.Sprintf("%s %d", s, n))
		}
	}
	if len(parts) == 0 {
		return "ninguno"
	}
	return strings.Join(parts, " · ")
}

// mdCell makes a value safe for a single Markdown table cell.
func mdCell(s string) string {
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "\n", " ")
	if s == "" {
		return "—"
	}
	return s
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n… (recortado)"
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
