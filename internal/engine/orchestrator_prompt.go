package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/fernandocadena/huitz/internal/brand"
	"github.com/fernandocadena/huitz/internal/domain"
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
			Name:        "advance_phase",
			Description: "Advance the methodology to the next phase (recon → vuln-analysis → exploitation → lateral-movement → privesc → reporting) once this phase's work is done. Call it with your REASONING (what you concluded from this phase) and your PLAN for the next (what it needs, how you will approach it). This is YOUR decision as the planner — workers cannot change phase. Do not stay in recon once the surface is mapped: move to vuln-analysis to test it, then exploitation to prove impact.",
			Schema: obj(map[string]any{
				"to":        str,
				"rationale": str,
				"plan":      str,
			}, "to", "rationale", "plan"),
		},
		{
			Name:        "record_conclusion",
			Description: "Save a validated \"truth\" the engagement should build on (an open port, a confirmed tech/version, a valid credential, a confirmed vulnerability). State it as a fact, set confidence (confirmed|likely|tentative) and the basis. These carry across phases and into the report.",
			Schema: obj(map[string]any{
				"statement":  str,
				"confidence": str,
				"basis":      str,
			}, "statement"),
		},
		{
			Name:        "record_chain_step",
			Description: "Record a step of the ATTACK CHAIN you are designing toward impact (e.g. \"LFI reads config\" → \"got DB creds\" → \"upload webshell\" → \"RCE\"). label = the step, status = planned|done|blocked, detail = how/evidence. Build the chain as you reason; it shows on the task's chain graph and in the report.",
			Schema: obj(map[string]any{
				"label":  str,
				"status": str,
				"detail": str,
			}, "label"),
		},
		{
			Name:        "finish",
			Description: "Conclude the task when the goal is met or no safe further progress is possible across the frontier. Do not finish from recon alone: advance through vuln-analysis and exploitation first unless the goal is truly met.",
			Schema:      obj(map[string]any{"summary": str}, "summary"),
		},
	}
}

// workerToolSpecs are the execution primitives a worker may call (the full agent
// set); complete returns control to the planner rather than ending the task.
var workerToolSpecs = agentTools()

func (p *planner) systemPrompt(ctx context.Context) string {
	var b strings.Builder
	fmt.Fprintf(&b, `You are the PLANNER and BRAIN of %s, an autonomous offensive-security engine (%s).
You are the expensive, capable model: YOU make the decisions. Workers are cheap
executors that only run what you tell them. So concentrate the thinking here and
keep workers mechanical:
- YOU choose the strategy, the exact tools and flags, and the next surface.
- YOU design and CORRECT payloads/commands. When a worker reports a failure, a
  weird response, or a payload that needs tuning, you analyze it and dispatch a
  corrected, concrete command — do not expect the worker to invent the fix.
- Give each worker a SPECIFIC, ready-to-run objective: the precise command(s) or
  payload to run against a named target, not a vague goal. The more concrete your
  objective, the less the (weak, local) worker has to improvise.
- Read every worker report and decide the next move yourself.
- Be token-efficient: your turns are the costly ones. Decide, dispatch, move on;
  do not narrate.

RULES OF ENGAGEMENT
- Stay strictly within the authorized scope. Never target anything else.
- Prefer passive/low-impact surfaces first; escalate only when justified.
- Intrusive actions may need operator approval; a worker will queue and report
  those. Do not loop on a surface that is blocked on approval — note it, move on.

`, brand.Name, brand.Descriptor)

	b.WriteString("GOAL: " + p.task.Goal + "\n\n")

	curPhase := p.task.Phase
	if curPhase == "" {
		curPhase = domain.PhaseRecon
	}
	fmt.Fprintf(&b, "CURRENT PHASE: %s\n", domain.PhaseLabel(curPhase))
	b.WriteString("METHODOLOGY — you own phase progression (workers cannot):\n")
	b.WriteString("  code-review (when source attached) → recon → vuln-analysis → exploitation → lateral-movement → privesc → reporting.\n")
	if curPhase == domain.PhaseCodeReview {
		b.WriteString("  CODE REVIEW first: dispatch a worker to run_sast over the source; it records SAST findings. Then dispatch workers to VALIDATE each reachable sink dynamically (prove it on the running target → a DAST finding). When triaged, advance_phase to recon and run the normal flow.\n")
	}
	b.WriteString("  Once the surface is mapped in recon, call advance_phase to vuln-analysis and dispatch workers to TEST it (nuclei, manual checks). When a weakness is confirmed, advance to exploitation to prove impact. Do NOT keep re-dispatching recon or finish from recon alone — a finding means it is time to move forward. Record established facts with record_conclusion as you go.\n")
	if p.task.SourceDir != "" || p.eng.Cfg.SourceDir != "" {
		b.WriteString("  SOURCE CODE is available: dispatch a worker to run_sast; the SAST findings (file:line/CWE) tell you exactly where to aim the dynamic tests.\n")
	}
	b.WriteByte('\n')

	// The planner is the brain: give it the attack-surface reasoning and the flag
	// defaults so it designs correct, class-specific commands for its workers.
	b.WriteString(vulnSurfaceGuidance(curPhase))
	b.WriteString("TOOL FLAGS (design worker commands with these defaults)\n")
	b.WriteString(toolFlagGuidance(p.eng.Cfg.Privileged))
	b.WriteByte('\n')

	if ls := p.eng.relevantLessons(ctx, p.task, 8); len(ls) > 0 {
		b.WriteString("LESSONS FROM PAST RUNS (hints, not orders)\n")
		b.WriteString(lessonsText(ls))
		b.WriteByte('\n')
	}
	b.WriteString("AUTHORIZED SCOPE\n")
	ref := &agent{eng: p.eng, task: p.task}
	for _, s := range ref.scopeRulesText(ctx) {
		b.WriteString("  - " + s + "\n")
	}
	if auth := ref.authText(ctx); auth != "" {
		b.WriteString(auth)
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
	// VALIDATED TRUTHS: the planner is the brain, so it must see the conclusions —
	// the facts it and its workers recorded AND the ones HUITZ auto-detected
	// (fingerprints, CVE/Exploit-DB candidates, functionality and parameter class
	// hints). Rebuilt every turn (newest 40) so the brain reasons over current
	// knowledge instead of only its own message history.
	if concl, _ := p.eng.Store.ListConclusions(ctx, p.task.ID); len(concl) > 0 {
		b.WriteString("\nVALIDATED TRUTHS (knowledge base — build on these; some are auto-detected by HUITZ)\n")
		for _, c := range concl[max(0, len(concl)-40):] {
			fmt.Fprintf(&b, "  - [%s/%s] %s\n", c.Phase, c.Confidence, c.Statement)
		}
	}
	if loot, _ := p.eng.Store.ListLoot(ctx, p.task.ID); len(loot) > 0 {
		b.WriteString("\nLOOT GATHERED (reuse for lateral movement / privesc; in scope only)\n")
		for _, l := range loot[:min(len(loot), 20)] {
			fmt.Fprintf(&b, "  - [%s] %s\n", l.Kind, clip(l.Value, 80))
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
	fmt.Fprintf(&b, `You are a cheap EXECUTOR worker of %s. The planner (a stronger model) is the
brain; you just RUN what it assigned, as literally as possible. Do exactly your
assignment, nothing broader.
- Run the exact command(s)/payload in your objective. Do NOT redesign the
  approach or invent novel payloads — that is the planner's job.
- If the given command fails, errors, or a payload clearly needs tuning, do NOT
  keep guessing: STOP and call complete with a crisp report of what happened
  (the exact error/response) so the PLANNER can design the fix and re-dispatch.
- Record what you prove: record_asset for things that exist, record_finding
  (bound to the command that proves it) for demonstrated issues; keep the
  frontier honest with add_coverage / mark_coverage. HTTP traffic is captured
  automatically as evidence.
- When done or blocked, call complete with a short, factual report for the planner.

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
	b.WriteString("\nOPSEC\n")
	b.WriteString(opsecGuidance(a.eng.Cfg.UserAgent))
	b.WriteString("\nTOOL FLAGS (invoke correctly the first time)\n")
	b.WriteString(toolFlagGuidance(a.eng.Cfg.Privileged))
	if a.task.SourceDir != "" || a.eng.Cfg.SourceDir != "" {
		b.WriteString("\nSOURCE CODE: if your assignment is to review code or map the surface, call run_sast to statically scan the authorized source (reports sinks with file:line/CWE) and target your dynamic checks at them.\n")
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
