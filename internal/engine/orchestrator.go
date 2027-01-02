package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/guard"
	"github.com/fernandocadena/huitz/internal/llm"
	"github.com/fernandocadena/huitz/internal/sandbox"
	"github.com/fernandocadena/huitz/internal/scope"
)

// runPlannerWorker drives a task with a two-level loop: a planner selects the
// next surface from the coverage frontier and dispatches a bounded worker to
// explore it; the worker runs tools, records assets/findings/evidence and marks
// coverage, then reports back so the planner decides the next move.
//
// Approvals do not hard-block in this mode: a worker queues an intrusive action
// for the operator and reports it, and the planner keeps exploring other
// surfaces. Deep interactive approve/resume stays in the single-agent mode.
func (e *Engine) runPlannerWorker(ctx context.Context, p *planner) error {
	e.audit(ctx, p.task, "task.running", "planner-worker orchestrator started",
		map[string]string{"provider": p.provider.Name(), "model": p.provider.Model()})

	// Seed the first user turn: some providers (Anthropic) reject a request with
	// an empty messages array, so the planner must open the conversation. The
	// goal, scope, known assets and frontier are already in the system prompt.
	if len(p.messages) == 0 {
		p.messages = []llm.Message{{Role: llm.RoleUser, Content: "Begin the engagement. Review the goal, authorized scope, known assets and coverage frontier in your instructions, then dispatch the first worker to the most valuable pending surface."}}
	}

	for {
		if st := guard.CheckBudget(p.task.Budget, p.task.Spent, time.Since(p.started)); !st.OK {
			e.audit(ctx, p.task, "task.budget", st.Reason, nil)
			return e.finish(ctx, p.task, domain.TaskDone, "stopped: "+st.Reason)
		}
		// Cooperative stop on operator pause/cancel.
		if s, _ := e.Store.GetTaskState(ctx, p.task.ID); s == domain.TaskPaused || s == domain.TaskCanceled {
			e.audit(ctx, p.task, "task."+string(s), "stopped by operator", nil)
			e.closeSessionIfDone(context.WithoutCancel(ctx), p.task.ID)
			return nil
		}
		// Pick up an operator-forced phase change (the "force advance phase" button)
		// so the planner dispatches workers for the new phase.
		if t, err := e.Store.GetTask(ctx, p.task.ID); err == nil && t.Phase != "" && t.Phase != p.task.Phase {
			p.task.Phase = t.Phase
			p.turnsInPhase = 0
		}
		// Inject any pending operator steering ("chat") before deciding the next
		// move, so the human can redirect the planner mid-run.
		p.drainDirectives(ctx)

		resp, prov, pname, err := e.chatWithFallback(ctx, p.task, "planner", p.providerName, p.provider, llm.Request{
			System:    p.systemPrompt(ctx),
			Messages:  p.messages,
			Tools:     plannerToolSpecs,
			MaxTokens: e.Cfg.LLM.MaxTokens,
		})
		p.provider, p.providerName = prov, pname
		if err != nil {
			e.audit(ctx, p.task, "llm.error", err.Error(), nil)
			return e.finish(ctx, p.task, domain.TaskFailed,
				"planner llm error: "+err.Error()+" — check the planner model host is reachable, or remove it from the LLM pool")
		}
		p.task.Spent.Turns++
		p.task.Spent.Tokens += resp.Usage.Total()
		_ = e.Store.UpdateTaskSpent(ctx, p.task.ID, p.task.Spent)

		p.messages = append(p.messages, llm.Message{Role: llm.RoleAssistant, Content: resp.Text, ToolCalls: resp.ToolCalls})

		if len(resp.ToolCalls) == 0 {
			if strings.TrimSpace(resp.Text) == "" {
				return e.finish(ctx, p.task, domain.TaskDone, "planner returned no action")
			}
			p.messages = append(p.messages, llm.Message{Role: llm.RoleUser,
				Content: "Dispatch a worker with assign_worker, or call finish when the goal is met."})
			continue
		}

		// Collect this turn's worker assignments so several can run concurrently;
		// handle finish/unknown inline.
		var workerTCs []llm.ToolCall
		for _, tc := range resp.ToolCalls {
			switch tc.Name {
			case "finish":
				var in struct {
					Summary string `json:"summary"`
				}
				_ = json.Unmarshal(tc.Input, &in)
				e.audit(ctx, p.task, "task.complete", in.Summary, nil)
				return e.finish(ctx, p.task, domain.TaskDone, in.Summary)
			case "assign_worker":
				workerTCs = append(workerTCs, tc)
			case "advance_phase":
				p.messages = append(p.messages, llm.Message{Role: llm.RoleTool, ToolCallID: tc.ID,
					Content: p.advancePhase(ctx, tc.Input)})
			case "record_conclusion":
				p.messages = append(p.messages, llm.Message{Role: llm.RoleTool, ToolCallID: tc.ID,
					Content: p.recordConclusion(ctx, tc.Input)})
			case "record_chain_step":
				out, _ := p.eng.recordChainStep(ctx, p.task, tc.Input)
				p.messages = append(p.messages, llm.Message{Role: llm.RoleTool, ToolCallID: tc.ID, Content: out})
			default:
				p.messages = append(p.messages, llm.Message{Role: llm.RoleTool, ToolCallID: tc.ID,
					Content: "unknown planner tool: " + tc.Name})
			}
		}
		switch len(workerTCs) {
		case 0:
			// nothing to dispatch this turn
		case 1:
			report := e.dispatchWorker(ctx, p, workerTCs[0].Input)
			p.messages = append(p.messages, llm.Message{Role: llm.RoleTool, ToolCallID: workerTCs[0].ID, Content: report})
		default:
			reports := e.dispatchWorkersParallel(ctx, p, workerTCs)
			for _, tc := range workerTCs {
				p.messages = append(p.messages, llm.Message{Role: llm.RoleTool, ToolCallID: tc.ID, Content: reports[tc.ID]})
			}
		}

		// Progress self-check FIRST: if the engagement is not producing new truths
		// or findings, nudge a change of approach — and in recon, advance early so
		// the run never lingers there mapping the same surface.
		if msg := p.progressCheck(ctx); msg != "" {
			p.messages = append(p.messages, llm.Message{Role: llm.RoleUser, Content: msg})
		}
		// Auto-advance so a planner that never calls advance_phase (common with
		// weaker models) does not get stuck forever in recon.
		p.turnsInPhase++
		if msg := p.maybeAutoAdvance(ctx); msg != "" {
			p.messages = append(p.messages, llm.Message{Role: llm.RoleUser, Content: msg})
		}
	}
}

// stallTurns is how many consecutive planner turns may pass with no new
// conclusion or finding before HUITZ nudges a change of approach.
const stallTurns = 4

// progressCheck watches whether the engagement is still producing results
// (conclusions + findings). When it stalls it injects a nudge to change the
// approach; in recon it advances early, so the run does not linger there mapping
// the same surface over and over.
func (p *planner) progressCheck(ctx context.Context) string {
	// Age all active hypotheses: increment turns_alive and mark stale those
	// that exceeded their TTL without new evidence.
	if staled, _ := p.eng.Store.AgeConclusionTurns(ctx, p.task.ID); staled > 0 {
		slog.Info("hypotheses marked stale", "task", p.task.ID, "count", staled)
	}
	concl, _ := p.eng.Store.ListConclusions(ctx, p.task.ID)
	finds, _ := p.eng.Store.ListFindings(ctx, p.task.CompanyID)
	// Count only REAL agent progress: findings plus conclusions that are not the
	// background CVE/exploit research HUITZ writes on its own. Otherwise the
	// automatic "Web intel for ..." / "Exploit-DB candidate ..." stream inflates the
	// signal every turn and the stall detector never fires — so a phase that is
	// actually stuck looks productive and the run never advances to exploitation.
	real := len(finds)
	for _, c := range concl {
		if !isBackgroundIntel(c.Statement) {
			real++
		}
	}
	cur := real
	if cur > p.lastSignals {
		p.lastSignals = cur
		p.stalled = 0
		return ""
	}
	p.stalled++
	if p.stalled < stallTurns {
		return ""
	}
	p.stalled = 0
	phase := p.task.Phase
	if phase == "" {
		phase = domain.PhaseRecon
	}
	// In recon AND vuln-analysis, a stall means "stop analyzing, start acting":
	// advance to the next phase (recon→vuln→exploitation) so the run reaches
	// exploitation instead of looping on validation.
	if phase == domain.PhaseRecon || phase == domain.PhaseVuln {
		next := domain.NextPhase(phase)
		if next != "" {
			_, _ = p.eng.Store.AddPhaseTransition(ctx, domain.PhaseTransition{
				TaskID: p.task.ID, From: phase, To: next,
				Rationale: fmt.Sprintf("progress stalled: %d turns with no new real finding/truth in %s — advancing to act on what is known", stallTurns, phase),
				Plan:      autoAdvancePlan(next),
			})
			_ = p.eng.Store.SetTaskPhase(ctx, p.task.ID, next)
			p.task.Phase = next
			if next == domain.PhaseExploit {
				p.eng.markFoothold(ctx, p.task)
			}
			p.turnsInPhase = 0
			p.eng.audit(ctx, p.task, "phase.progress_advance", string(phase)+" → "+string(next), nil)
			if phase == domain.PhaseRecon {
				return "No new truths or findings for several turns in recon — the surface is mapped. Methodology advanced to " +
					domain.PhaseLabel(next) + ". " + autoAdvancePlan(next) +
					" Stop re-enumerating; start TESTING the mapped surface and the pending coverage-frontier items."
			}
			return "No new findings for several turns in vulnerability analysis — stop researching and START EXPLOITING. Methodology advanced to " +
				domain.PhaseLabel(next) + ". " + autoAdvancePlan(next) +
				" Take the validated CVEs / Exploit-DB candidates and the pending coverage items and attempt a working exploit to prove impact."
		}
	}
	p.eng.audit(ctx, p.task, "progress.stalled", string(phase),
		map[string]string{"turns": fmt.Sprint(stallTurns)})
	return "PROGRESS STALLED: no new truth or finding for " + fmt.Sprint(stallTurns) +
		" turns. Change approach — pick a DIFFERENT surface or technique, work an untested coverage-frontier item, escalate payload complexity, or advance_phase if this phase is exhausted. Do not repeat the same failing probes."
}

// maybeAutoAdvance moves the planner's methodology forward when it has spent too
// many turns in a phase without calling advance_phase. Mirrors the single
// agent's auto-advance so planner-worker runs progress past recon.
func (p *planner) maybeAutoAdvance(ctx context.Context) string {
	if p.turnsInPhase < autoAdvanceTurns {
		return ""
	}
	cur := p.task.Phase
	if cur == "" {
		cur = domain.PhaseRecon
	}
	next := domain.NextPhase(cur)
	if next == "" {
		return "" // already at the last phase
	}
	_, _ = p.eng.Store.AddPhaseTransition(ctx, domain.PhaseTransition{
		TaskID: p.task.ID, From: cur, To: next,
		Rationale: fmt.Sprintf("auto-advanced: %d turns in %s without an explicit advance_phase", p.turnsInPhase, cur),
		Plan:      autoAdvancePlan(next),
	})
	_ = p.eng.Store.SetTaskPhase(ctx, p.task.ID, next)
	p.task.Phase = next
	if next == domain.PhaseExploit {
		p.eng.markFoothold(ctx, p.task)
	}
	p.turnsInPhase = 0
	p.eng.audit(ctx, p.task, "phase.auto_advance", string(cur)+" → "+string(next),
		map[string]string{"turns_in_phase": fmt.Sprint(p.turnsInPhase)})
	return "You spent many turns in the " + string(cur) + " phase. Methodology auto-advanced to " +
		domain.PhaseLabel(next) + ". " + autoAdvancePlan(next) +
		" Dispatch workers for this phase; call advance_phase yourself at the next boundary."
}

// advancePhase handles the planner's advance_phase tool call.
func (p *planner) advancePhase(ctx context.Context, input json.RawMessage) string {
	var in struct {
		To        string `json:"to"`
		Rationale string `json:"rationale"`
		Plan      string `json:"plan"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return "invalid input: " + err.Error()
	}
	to := domain.Phase(strings.ToLower(strings.TrimSpace(in.To)))
	if !domain.ValidPhase(to) {
		return "unknown phase " + in.To + "; valid: recon, vuln-analysis, exploitation, lateral-movement, privesc, reporting"
	}
	if strings.TrimSpace(in.Rationale) == "" || strings.TrimSpace(in.Plan) == "" {
		return "advance_phase needs both a rationale and a plan — this is the decision point between phases."
	}
	from := p.task.Phase
	if from == "" {
		from = domain.PhaseRecon
	}
	_, _ = p.eng.Store.AddPhaseTransition(ctx, domain.PhaseTransition{
		TaskID: p.task.ID, From: from, To: to, Rationale: in.Rationale, Plan: in.Plan,
	})
	_ = p.eng.Store.SetTaskPhase(ctx, p.task.ID, to)
	p.task.Phase = to
	if to == domain.PhaseExploit {
		p.eng.markFoothold(ctx, p.task)
	}
	p.turnsInPhase = 0
	p.eng.audit(ctx, p.task, "phase.advance", string(from)+" → "+string(to)+": "+in.Rationale,
		map[string]string{"from": string(from), "to": string(to), "plan": in.Plan})
	return "Phase advanced to " + domain.PhaseLabel(to) + ". Dispatch workers for it."
}

// recordConclusion handles the planner's record_conclusion tool call.
func (p *planner) recordConclusion(ctx context.Context, input json.RawMessage) string {
	var in struct {
		Statement  string `json:"statement"`
		Confidence string `json:"confidence"`
		Basis      string `json:"basis"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return "invalid input: " + err.Error()
	}
	if strings.TrimSpace(in.Statement) == "" {
		return "record_conclusion needs a statement (the fact, phrased plainly)"
	}
	conf := strings.ToLower(strings.TrimSpace(in.Confidence))
	switch conf {
	case "confirmed", "likely", "tentative":
	default:
		conf = "likely"
	}
	phase := p.task.Phase
	if phase == "" {
		phase = domain.PhaseRecon
	}
	if _, err := p.eng.Store.AddConclusion(ctx, domain.Conclusion{
		TaskID: p.task.ID, CompanyID: p.task.CompanyID, Phase: phase,
		Statement: in.Statement, Confidence: conf, Basis: in.Basis,
	}); err != nil {
		return "could not save conclusion: " + err.Error()
	}
	p.eng.audit(ctx, p.task, "conclusion.recorded", in.Statement,
		map[string]string{"confidence": conf, "phase": string(phase)})
	msg := "Conclusion saved (" + conf + ")."
	// Same automatic fingerprint->CVE loop as the single-agent/worker path: a
	// product+version fact auto-queries local Exploit-DB and records candidates.
	if n := p.eng.lookupExploits(ctx, p.task, p.runner, in.Statement); n > 0 {
		msg += fmt.Sprintf(" HUITZ searched Exploit-DB and recorded %d candidate exploit(s).", n)
	}
	return msg
}

// dispatchWorkersParallel runs several worker assignments from one planner turn
// concurrently, bounded by MaxParallelWorkers (default 2). It de-duplicates
// assignments that target the same surface/objective (so two workers never repeat
// the same work), aggregates each worker's budget spend into the shared task once
// at the end, and returns a report per tool-call id.
func (e *Engine) dispatchWorkersParallel(ctx context.Context, p *planner, tcs []llm.ToolCall) map[string]string {
	reports := make(map[string]string, len(tcs))
	maxPar := e.maxParallelWorkers()
	base := p.task.Spent
	seen := map[string]bool{}

	type result struct {
		id    string
		text  string
		spent domain.Budget
	}
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		out []result
	)
	sem := make(chan struct{}, maxPar)

	for _, tc := range tcs {
		// De-dup within the batch: skip a second worker on the same surface/objective.
		key := dedupKey(tc.Input)
		if key != "" && seen[key] {
			reports[tc.ID] = "skipped: another worker this turn already covers that surface — pick a different surface to avoid duplicate work."
			continue
		}
		seen[key] = true

		w, errMsg := e.prepareWorker(ctx, p, tc.Input, base)
		if w == nil {
			reports[tc.ID] = errMsg
			continue
		}
		w.parallel = true
		wg.Add(1)
		go func(id string, w *agent) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			summary, err := w.workerLoop(ctx)
			if err != nil {
				summary = "worker error: " + err.Error()
			} else if summary == "" {
				summary = "(worker returned no summary)"
			}
			mu.Lock()
			out = append(out, result{id: id, text: summary, spent: w.task.Spent})
			mu.Unlock()
		}(tc.ID, w)
	}
	wg.Wait()

	// Aggregate each worker's spend delta over the shared baseline, then persist once.
	agg := base
	for _, r := range out {
		agg.Turns += r.spent.Turns - base.Turns
		agg.ToolCalls += r.spent.ToolCalls - base.ToolCalls
		agg.Tokens += r.spent.Tokens - base.Tokens
		reports[r.id] = "WORKER REPORT: " + r.text
		e.audit(ctx, p.task, "worker.report", r.text, nil)
	}
	p.task.Spent = agg
	_ = e.Store.UpdateTaskSpent(ctx, p.task.ID, agg)
	return reports
}

// dedupKey is a lowercase surface|objective key for de-duplicating worker
// assignments in a batch.
func dedupKey(input json.RawMessage) string {
	var in struct {
		Objective string `json:"objective"`
		Surface   string `json:"surface_label"`
	}
	_ = json.Unmarshal(input, &in)
	return strings.ToLower(strings.TrimSpace(in.Surface + "|" + in.Objective))
}

// dispatchWorker builds and runs a single worker synchronously (one assignment
// per turn), writing its spend back to the shared task.
func (e *Engine) dispatchWorker(ctx context.Context, p *planner, input json.RawMessage) string {
	w, errMsg := e.prepareWorker(ctx, p, input, p.task.Spent)
	if w == nil {
		return errMsg
	}
	summary, err := w.workerLoop(ctx)
	p.task = w.task // carry spend back
	_ = e.Store.UpdateTaskSpent(ctx, p.task.ID, p.task.Spent)
	if err != nil {
		return "worker error: " + err.Error()
	}
	if summary == "" {
		summary = "(worker returned no summary)"
	}
	e.audit(ctx, p.task, "worker.report", summary, map[string]string{"surface": w.objective})
	return "WORKER REPORT: " + summary
}

// prepareWorker parses an assign_worker request and builds a bounded worker agent
// from a baseline spend snapshot, applying any named agent profile and routing to
// a worker-role provider. It returns (nil, message) when the request is invalid.
func (e *Engine) prepareWorker(ctx context.Context, p *planner, input json.RawMessage, base domain.Budget) (*agent, string) {
	var in struct {
		Objective string   `json:"objective"`
		Surface   string   `json:"surface_label"`
		Agent     string   `json:"agent"`
		Skills    []string `json:"skills"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return nil, "invalid assign_worker input: " + err.Error()
	}
	if strings.TrimSpace(in.Objective) == "" {
		return nil, "assign_worker requires an objective"
	}
	enabled := p.enabled
	if len(in.Skills) > 0 {
		enabled = in.Skills
	}
	var profileInstr, profileName string
	if strings.TrimSpace(in.Agent) != "" {
		if prof, err := e.Store.GetAgentByName(ctx, in.Agent); err == nil && prof.Enabled {
			profileInstr = prof.Instructions
			profileName = prof.Name
			if len(in.Skills) == 0 && len(prof.Skills) > 0 {
				enabled = prof.Skills
			}
		}
	}
	if in.Surface != "" {
		if it, err := e.Store.AddCoverage(ctx, domain.CoverageItem{TaskID: p.task.ID, Label: in.Surface}); err == nil {
			_ = e.Store.SetCoverageStatus(ctx, it.ID, domain.CoverageActive, "")
		}
	}
	wprov, wname, fb := p.provider, p.providerName, false
	if prov, name, isFb, err := e.providerFor(ctx, "worker", ""); err == nil && prov != nil {
		wprov, wname, fb = prov, name, isFb
	}
	if fb {
		e.audit(ctx, p.task, "llm.fallback", "no healthy worker profile; using "+wname, nil)
	}
	e.audit(ctx, p.task, "worker.dispatched", in.Objective,
		map[string]string{"surface": in.Surface, "agent": profileName, "model": wprov.Model()})

	task := p.task // value copy; its Spent starts from the shared baseline
	task.Spent = base
	return &agent{
		eng:          e,
		task:         task,
		policy:       p.policy,
		provider:     wprov,
		providerName: wname,
		runner:       p.runner,
		started:      p.started,
		enabled:      enabled,
		worker:       true,
		objective:    in.Objective,
		toolCap:      e.workerCap(),
		profileName:  profileName,
		profileInstr: profileInstr,
	}, ""
}

func (e *Engine) workerCap() int {
	if e.Cfg.WorkerToolCalls > 0 {
		return e.Cfg.WorkerToolCalls
	}
	return 6
}

// maxParallelWorkers is how many workers may run concurrently (default 2).
func (e *Engine) maxParallelWorkers() int {
	if e.Cfg.MaxParallelWorkers > 0 {
		return e.Cfg.MaxParallelWorkers
	}
	return 2
}

// workerLoop runs the agent as a bounded worker: it executes its assignment and
// returns a summary instead of finishing the whole task. It never hard-blocks.
func (a *agent) workerLoop(ctx context.Context) (string, error) {
	e := a.eng
	a.messages = []llm.Message{{Role: llm.RoleUser, Content: a.workerKickoff(ctx)}}

	for {
		if st := guard.CheckBudget(a.task.Budget, a.task.Spent, time.Since(a.started)); !st.OK {
			return "stopped (task budget): " + st.Reason, nil
		}
		// Operator steering lands immediately: if the human posted a directive
		// while this worker was running, stop and hand control back so the planner
		// drains the directive and re-plans with it. We only peek (not consume);
		// the planner consumes.
		if pend, _ := e.Store.ListDirectives(ctx, a.task.ID, true); len(pend) > 0 {
			e.audit(ctx, a.task, "worker.interrupted", "stopped for operator steering", nil)
			return "Interrupted: the operator sent new steering. Returning to the planner so it can apply the directive before continuing.", nil
		}
		// A cooperative stop also applies mid-worker (pause/cancel).
		if s, _ := e.Store.GetTaskState(ctx, a.task.ID); s == domain.TaskPaused || s == domain.TaskCanceled {
			return "stopped by operator", nil
		}
		wrole := "worker"
		if a.profileName != "" {
			wrole = "worker:" + a.profileName
		}
		// Route through chatWithFallback so a broken worker profile (wrong model,
		// bad key) falls back to another healthy model instead of hard-failing and
		// blocking the whole engagement.
		resp, prov, pname, err := e.chatWithFallback(ctx, a.task, wrole, a.providerName, a.provider, llm.Request{
			System:    a.workerSystemPrompt(ctx),
			Messages:  a.messages,
			Tools:     workerToolSpecs,
			MaxTokens: e.Cfg.LLM.MaxTokens,
		})
		if err != nil {
			return "", err
		}
		a.provider, a.providerName = prov, pname
		a.task.Spent.Turns++
		a.task.Spent.Tokens += resp.Usage.Total()
		// A parallel worker must not write the shared task's spend concurrently;
		// the planner aggregates each worker's delta after the batch.
		if !a.parallel {
			_ = e.Store.UpdateTaskSpent(ctx, a.task.ID, a.task.Spent)
		}

		a.messages = append(a.messages, llm.Message{Role: llm.RoleAssistant, Content: resp.Text, ToolCalls: resp.ToolCalls})

		if len(resp.ToolCalls) == 0 {
			// No action: treat prose as the report.
			return strings.TrimSpace(resp.Text), nil
		}
		for _, tc := range resp.ToolCalls {
			if tc.Name == "complete" {
				var in struct {
					Summary string `json:"summary"`
				}
				_ = json.Unmarshal(tc.Input, &in)
				return in.Summary, nil
			}
			result, _ := a.dispatch(ctx, tc)
			a.messages = append(a.messages, llm.Message{Role: llm.RoleTool, ToolCallID: tc.ID, Content: result})
		}
	}
}

// planner holds the per-run state of the planner loop.
type planner struct {
	eng          *Engine
	task         domain.Task
	policy       *scope.Policy
	provider     llm.Provider
	providerName string
	runner       sandbox.Runner
	started      time.Time
	enabled      []string
	messages     []llm.Message
	turnsInPhase int // turns spent in the current phase (drives auto-advance)
	lastSignals  int // conclusions+findings count at last progress (stall detect)
	stalled      int // consecutive turns with no new conclusion/finding
}

// drainDirectives injects pending operator steering ("chat") into the planner's
// context as a user turn and marks it consumed, so a human can redirect the run
// mid-flight. Mirrors (*agent).drainDirectives for the planner-worker loop.
func (p *planner) drainDirectives(ctx context.Context) {
	ds, err := p.eng.Store.ListDirectives(ctx, p.task.ID, true)
	if err != nil || len(ds) == 0 {
		return
	}
	var b strings.Builder
	b.WriteString("OPERATOR DIRECTIVE (follow this guidance from the human operator; it refines your task):\n")
	for _, d := range ds {
		b.WriteString("- " + d.Text + "\n")
		_ = p.eng.Store.MarkDirectiveConsumed(ctx, d.ID)
	}
	p.messages = append(p.messages, llm.Message{Role: llm.RoleUser, Content: b.String()})
	p.eng.audit(ctx, p.task, "operator.directive", strings.TrimSpace(b.String()), nil)
}
