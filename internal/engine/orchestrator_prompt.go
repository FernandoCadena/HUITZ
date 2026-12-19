package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/fernandocadena/huitz/internal/brand"
	"github.com/fernandocadena/huitz/internal/llm"
)

// plannerToolSpecs are the only tools the planner may call: it decides, it does
// not execute. Execution happens inside dispatched workers.
var plannerToolSpecs = buildPlannerToolSpecs()

func buildPlannerToolSpecs() []llm.ToolSpec {
	obj := func(props map[string]any, required ...string) json.RawMessage {
		if required == nil {
			required = []string{}
		}
		return mustSchema(map[string]any{"type": "object", "properties": props, "required": required})
	}
	str := map[string]any{"type": "string"}
	strArr := map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
	return []llm.ToolSpec{
		{
			Name:        "assign_worker",
			Description: "Dispatch a bounded worker to explore ONE surface to completion. Give a precise objective and, when it maps to the frontier, the surface_label. Optionally dispatch it under an agent profile (see AVAILABLE AGENTS) to specialize it; the profile sets the worker's instructions and default skills. The worker runs tools, records assets/findings/evidence and marks coverage, then reports back. Intrusive actions it cannot auto-run are queued for operator approval and reported.",
			Schema: obj(map[string]any{
				"objective":     str,
				"surface_label": str,
				"agent":         str,
				"skills":        strArr,
			}, "objective"),
		},
		{
			Name:        "finish",
			Description: "Conclude the task when the goal is met or no safe further progress is possible across the frontier.",
			Schema:      obj(map[string]any{"summary": str}, "summary"),
		},
	}
}

// workerToolSpecs are the execution primitives a worker may call (the full agent
// set); complete returns control to the planner rather than ending the task.
var workerToolSpecs = agentTools()

func (p *planner) systemPrompt(ctx context.Context) string {
	var b strings.Builder
	fmt.Fprintf(&b, `You are the PLANNER of %s, an autonomous offensive-security engine (%s).
You do not run tools yourself. You decide what to explore next and dispatch a
bounded worker to do it, one surface at a time, then read its report and choose
the next move. Work the coverage frontier deliberately: prefer pending surfaces,
avoid re-treading settled ones, and finish when the goal is met.

RULES OF ENGAGEMENT
- Stay strictly within the authorized scope. Never target anything else.
- Prefer passive/low-impact surfaces first; escalate only when justified.
- Intrusive actions may need operator approval; a worker will queue and report
  those. Do not loop on a surface that is blocked on approval — note it, move on.

`, brand.Name, brand.Descriptor)

	b.WriteString("GOAL: " + p.task.Goal + "\n\n")
	if ls := p.eng.relevantLessons(ctx, p.task, 8); len(ls) > 0 {
		b.WriteString("LESSONS FROM PAST RUNS (hints, not orders)\n")
		b.WriteString(lessonsText(ls))
		b.WriteByte('\n')
	}
	b.WriteString("AUTHORIZED SCOPE\n")
	for _, s := range (&agent{eng: p.eng, task: p.task}).scopeRulesText(ctx) {
		b.WriteString("  - " + s + "\n")
	}

	assets, _ := p.eng.Store.ListAssets(ctx, p.task.CompanyID)
	if len(assets) > 0 {
		b.WriteString("\nKNOWN ASSETS\n")
		for _, as := range assets[:min(len(assets), 40)] {
			fmt.Fprintf(&b, "  - %s %s\n", as.Kind, as.Value)
		}
	}
	cov, _ := p.eng.Store.ListCoverage(ctx, p.task.ID)
	if len(cov) > 0 {
		b.WriteString("\nCOVERAGE FRONTIER\n")
		for _, c := range cov {
			note := ""
			if c.Note != "" {
				note = " — " + clip(c.Note, 120)
			}
			fmt.Fprintf(&b, "  - [%s] %s (%s)%s\n", c.Status, c.Label, c.Kind, note)
		}
	}
	findings, _ := p.eng.Store.ListFindings(ctx, p.task.CompanyID)
	if len(findings) > 0 {
		b.WriteString("\nFINDINGS SO FAR\n")
		for _, f := range findings[:min(len(findings), 30)] {
			fmt.Fprintf(&b, "  - (%s) %s [%s]\n", f.Severity, f.Title, f.State)
		}
	}
	appr, _ := p.eng.Store.ListApprovals(ctx, p.task.ID, true)
	if len(appr) > 0 {
		b.WriteString("\nPENDING OPERATOR APPROVALS (do not re-dispatch these)\n")
		for _, a := range appr {
			fmt.Fprintf(&b, "  - %s: %s\n", a.ID, strings.Join(a.Argv, " "))
		}
	}
	if agents, _ := p.eng.Store.ListAgents(ctx); len(agents) > 0 {
		b.WriteString("\nAVAILABLE AGENTS (dispatch assign_worker with agent=<name> to specialize)\n")
		for _, ag := range agents {
			if ag.Enabled {
				fmt.Fprintf(&b, "  - %s: %s\n", ag.Name, ag.Role)
			}
		}
	}
	fmt.Fprintf(&b, "\nYou may dispatch SEVERAL workers in one turn (assign_worker multiple times) to work DIFFERENT surfaces at once — up to %d run in parallel. Give each a distinct surface_label so they never duplicate work. Dispatch the next worker(s), or finish.", p.eng.maxParallelWorkers())
	return b.String()
}

func (a *agent) workerSystemPrompt(ctx context.Context) string {
	var b strings.Builder
	fmt.Fprintf(&b, `You are a WORKER of %s, dispatched by the planner to explore ONE surface.
Do exactly your assignment, nothing broader. Run tools, read output carefully,
record assets (record_asset) and demonstrated issues (record_finding, bound to
the command that proves them), and keep the frontier honest with add_coverage /
mark_coverage. HTTP traffic is captured automatically as verifiable evidence.
When done (or blocked), call complete with a short report for the planner.

RULES OF ENGAGEMENT
- Stay strictly within the authorized scope.
- Intrusive actions may require approval; if one is queued, note it in your
  report and do not retry it.

`, brand.Name)
	if a.profileName != "" {
		fmt.Fprintf(&b, "YOUR ROLE: %s\n", a.profileName)
		if a.profileInstr != "" {
			b.WriteString(a.profileInstr + "\n")
		}
		b.WriteByte('\n')
	}
	b.WriteString("AUTHORIZED SCOPE\n")
	for _, s := range a.scopeRulesText(ctx) {
		b.WriteString("  - " + s + "\n")
	}
	if skillsText := a.enabledSkillsText(); skillsText != "" {
		b.WriteString("\nSKILLS AVAILABLE (load with load_skill before applying)\n")
		b.WriteString(skillsText)
	}
	return b.String()
}

func (a *agent) workerKickoff(ctx context.Context) string {
	var b strings.Builder
	fmt.Fprintf(&b, "ASSIGNMENT: %s\n\n", a.objective)
	if a.toolCap > 0 {
		fmt.Fprintf(&b, "You may run at most %d tools before reporting back.\n\n", a.toolCap)
	}
	assets, _ := a.eng.Store.ListAssets(ctx, a.task.CompanyID)
	if len(assets) > 0 {
		b.WriteString("KNOWN ASSETS:\n")
		for _, as := range assets[:min(len(assets), 30)] {
			fmt.Fprintf(&b, "  - %s %s\n", as.Kind, as.Value)
		}
		b.WriteByte('\n')
	}
	b.WriteString("Begin your assignment. Stay in scope. Call complete with your report when done.")
	return b.String()
}
