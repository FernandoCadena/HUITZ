// Package engine is HUITZ's autonomous core: it drives a task from a goal to a
// result through a closed loop. An LLM agent plans intents (nodes in the
// exploration graph), executes them by calling tools, and writes results back
// as assets and findings. Every tool call is vetted by the guard (allow / deny
// / needs-approval) and the scope policy before the sandbox runs it, counts
// against the task budget, and appends to the audit trail. When a call needs a
// human, the task blocks and the loop stops; it resumes once the operator
// decides.
//
// The durable memory of a task is its graphs — assets, intents, commands and
// findings — not a chat transcript. Each Run rebuilds the agent's context from
// that stored state, which keeps resumption simple and the audit trail whole.
package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fernandocadena/huitz/internal/config"
	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/evidence"
	"github.com/fernandocadena/huitz/internal/guard"
	"github.com/fernandocadena/huitz/internal/itztli"
	"github.com/fernandocadena/huitz/internal/llm"
	"github.com/fernandocadena/huitz/internal/notify"
	"github.com/fernandocadena/huitz/internal/oob"
	"github.com/fernandocadena/huitz/internal/proxy"
	"github.com/fernandocadena/huitz/internal/sandbox"
	"github.com/fernandocadena/huitz/internal/scope"
	"github.com/fernandocadena/huitz/internal/skills"
	"github.com/fernandocadena/huitz/internal/store"
	"github.com/fernandocadena/huitz/internal/stream"
	"github.com/fernandocadena/huitz/internal/websearch"
)

// ProviderFactory builds an LLM provider for a task's profile.
type ProviderFactory func(profile string) (llm.Provider, error)

// RunnerFactory builds a sandbox runner bound to a scope policy, with extra
// environment (the egress-proxy and CA-trust variables) injected into every
// spawned tool.
type RunnerFactory func(policy *scope.Policy, extraEnv []string) sandbox.Runner

// Engine orchestrates tasks.
type Engine struct {
	Store    *store.Store
	Cfg      config.Config
	Skills   *skills.Registry
	Guard    guard.Rules
	Provider ProviderFactory
	Runner   RunnerFactory

	// Pool, when set, routes completions across named profiles by role
	// (planner/worker/judge) with health + fallback. Falls back to Provider
	// when nil.
	Pool *llm.Pool

	// Egress, when enabled and wired, makes every task run behind a
	// scope-enforcing MITM proxy that records tool traffic as evidence.
	Egress   bool
	Evidence *evidence.Logger
	CA       *proxy.CA

	// OOB, when set, is the out-of-band interaction webhook. It lets the agent
	// mint callback URLs (with a reason) to plant in blind payloads and detect
	// when a target calls back — proof of a blind/out-of-band vulnerability.
	OOB *oob.Server

	// Sessions, when set, manages the per-task persistent shells used by the
	// "session" execution mode. Nil in the default one-shot mode.
	Sessions *sandbox.SessionManager

	// Stream, when set, receives live task events (command start/output/end and
	// audit) for real-time streaming to the UI over SSE.
	Stream *stream.Hub

	// Search, when set, gives the agent an open-internet knowledge lookup via the
	// web_search tool (research, not scope-limited).
	Search websearch.Searcher

	// Notify, when set, alerts the operator on notable events (foothold reached,
	// high/critical finding). Nil disables notifications.
	Notify *notify.Notifier

	// webPool caches the Pool built from the web-configured profiles, keyed by a
	// signature of that list, so it is rebuilt only when the operator edits it —
	// preserving per-member health/failover state between runs.
	webPoolMu  sync.Mutex
	webPoolSig string
	webPoolVal *llm.Pool

	// Itztli, when set, talks to an ITZTLI endpoint manager for
	// post-exploitation command execution on compromised hosts.
	Itztli *itztli.Client

	// cveResearched dedups CVE/exploit research per task+product+version across the
	// run (key "taskID|product|mm"), so the same fingerprint is not researched twice
	// whether it came from recon output or a recorded conclusion.
	cveResearched sync.Map

	// throttleMu guards throttleLast, the last tool-run time per host, used by the
	// OPSEC per-host throttle.
	throttleMu   sync.Mutex
	throttleLast map[string]time.Time
}

// New builds an Engine with default wiring from config.
func New(st *store.Store, cfg config.Config, reg *skills.Registry) *Engine {
	g := guard.NewDefaultRules()
	g.AllowPrefixes = append(g.AllowPrefixes, cfg.AllowPrefixes...)
	return &Engine{
		Store:  st,
		Cfg:    cfg,
		Skills: reg,
		Guard:  g,
		Provider: func(profile string) (llm.Provider, error) {
			return llm.New(cfg.LLM)
		},
		Runner: func(policy *scope.Policy, extraEnv []string) sandbox.Runner {
			return &sandbox.LocalRunner{
				AllowExec:     cfg.AllowToolExec,
				Policy:        policy,
				ScopePrecheck: cfg.SandboxScopePrecheck,
				DataDir:       cfg.DataDir,
				RunUser:       cfg.RunUser,
				Wrap:          cfg.SandboxWrap,
				Privileged:    cfg.Privileged,
				ExtraEnv:      extraEnv,
			}
		},
	}
}

// providerFor selects a provider for a role. With a pool it routes by role and
// returns the chosen profile name (for health reporting) and whether the choice
// was a fallback; without a pool it uses the single Provider factory.
func (e *Engine) providerFor(ctx context.Context, role, profile string) (llm.Provider, string, bool, error) {
	// 1. A web-configured pool (two or more named profiles with roles) wins: the
	//    operator built it deliberately from the panel. Routes by role.
	if pool, ok := e.loadWebPool(ctx); ok {
		prov, name, fb := pool.Provider(role)
		return prov, name, fb, nil
	}
	// 2. A single web override (simple mode) serves every role.
	if ov, ok := e.loadLLMOverride(ctx); ok {
		prov, err := llm.New(ov)
		return prov, "", false, err
	}
	// 3. The startup env pool.
	if e.Pool != nil {
		prov, name, fb := e.Pool.Provider(role)
		return prov, name, fb, nil
	}
	// 4. The startup single provider.
	prov, err := e.Provider(profile)
	return prov, "", false, err
}

// loadWebPool builds (and caches) an llm.Pool from the operator's web-configured
// profiles. The cache is keyed by a signature of the list so health/failover
// state survives between runs and is dropped only when the operator edits it.
func (e *Engine) loadWebPool(ctx context.Context) (*llm.Pool, bool) {
	profs, err := e.Store.GetLLMProfiles(ctx)
	if err != nil || len(profs) == 0 {
		return nil, false
	}
	sig := poolSignature(profs)
	e.webPoolMu.Lock()
	defer e.webPoolMu.Unlock()
	if e.webPoolVal != nil && e.webPoolSig == sig {
		return e.webPoolVal, true
	}
	cfgs := make([]config.LLMProfile, 0, len(profs))
	for _, p := range profs {
		if p.Disabled {
			continue // kept in config but out of the active pool
		}
		cfgs = append(cfgs, config.LLMProfile{
			Name: p.Name, Provider: p.Provider, BaseURL: p.BaseURL, Model: p.Model,
			APIKey: p.APIKey, MaxTokens: p.MaxTokens, Roles: p.Roles, Priority: p.Priority,
		})
	}
	if len(cfgs) == 0 {
		return nil, false // all profiles disabled → no web pool
	}
	pool, perr := llm.NewPool(cfgs)
	if perr != nil {
		return nil, false
	}
	e.webPoolVal = pool
	e.webPoolSig = sig
	return pool, true
}

// poolSignature is a stable fingerprint of the pool list (secrets reduced to a
// present/absent bit) used to decide whether the cached pool is still current.
func poolSignature(profs []domain.LLMProfile) string {
	var b strings.Builder
	for _, p := range profs {
		fmt.Fprintf(&b, "%s|%s|%s|%s|%v|%d|%d|%t|%t\n",
			p.Name, p.Provider, p.BaseURL, p.Model, p.Roles, p.Priority, p.MaxTokens, p.APIKey != "", p.Disabled)
	}
	return b.String()
}

// effectiveOrchestrator returns the orchestrator mode the operator chose in the
// panel, falling back to the startup HUITZ_ORCHESTRATOR config.
func (e *Engine) effectiveOrchestrator(ctx context.Context) string {
	if m, ok, _ := e.Store.GetOrchestrator(ctx); ok && m != "" {
		return m
	}
	return e.Cfg.Orchestrator
}

// loadLLMOverride returns the web-configured LLM profile when one is saved and
// usable (has a provider and model). Errors and empties fall back to env config.
func (e *Engine) loadLLMOverride(ctx context.Context) (config.LLMProfile, bool) {
	s, ok, err := e.Store.GetLLMSettings(ctx)
	if err != nil || !ok {
		return config.LLMProfile{}, false
	}
	if s.Provider == "" || s.Model == "" {
		return config.LLMProfile{}, false
	}
	return config.LLMProfile{
		Provider:  s.Provider,
		BaseURL:   s.BaseURL,
		Model:     s.Model,
		APIKey:    s.APIKey,
		MaxTokens: s.MaxTokens,
	}, true
}

// EffectiveLLM reports the LLM configuration currently in effect, for display in
// the UI. The key is never returned; keySet says whether one is configured.
// source is "web" when a web override is active, otherwise "env".
func (e *Engine) EffectiveLLM(ctx context.Context) (provider, baseURL, model string, keySet bool, source string) {
	if profs, _ := e.Store.GetLLMProfiles(ctx); len(profs) > 0 {
		var enabled []domain.LLMProfile
		for _, p := range profs {
			if !p.Disabled {
				enabled = append(enabled, p)
			}
		}
		if len(enabled) > 0 {
			p := enabled[0]
			src := "web-pool"
			if len(enabled) == 1 {
				src = "web"
			}
			return p.Provider, p.BaseURL, p.Model, p.APIKey != "", src
		}
	}
	if ov, ok := e.loadLLMOverride(ctx); ok {
		return ov.Provider, ov.BaseURL, ov.Model, ov.APIKey != "", "web"
	}
	return e.Cfg.LLM.Provider, e.Cfg.LLM.BaseURL, e.Cfg.LLM.Model, e.Cfg.LLM.APIKey != "", "env"
}

// reportLLM records a completion outcome against the pool (no-op without one).
func (e *Engine) reportLLM(name string, ok bool) {
	if e.Pool != nil && name != "" {
		e.Pool.Report(name, ok)
	}
}

// ErrNoScope is returned when a task's company has no scope rules. The engine
// refuses to act against an unbounded target.
var ErrNoScope = errors.New("engine: company has no scope rules; refusing to run")

// Run advances a task until it completes, blocks on approval, or exhausts its
// budget. It is safe to call again to resume a blocked/running task.
func (e *Engine) Run(ctx context.Context, taskID string, enabledSkills []string) error {
	task, err := e.Store.GetTask(ctx, taskID)
	if err != nil {
		return fmt.Errorf("load task: %w", err)
	}
	if task.State == domain.TaskDone || task.State == domain.TaskCanceled {
		return nil
	}
	// Flip to running up front, before any setup that could block or fail, so a
	// launched task is never silently stuck in "pending": from here every exit
	// path lands on a terminal state (running→done/failed/blocked) or flips the
	// task back to failed with a reason the operator can see.
	if task.State == domain.TaskPending {
		_ = e.Store.UpdateTaskState(ctx, taskID, domain.TaskRunning, "")
		task.State = domain.TaskRunning
	}
	// Fall back to the task's persisted skills when the caller passes none, so
	// a resume keeps the same enabled skills.
	if enabledSkills == nil {
		enabledSkills = task.Skills
	}

	rules, err := e.Store.ListScopeRules(ctx, task.CompanyID)
	if err != nil {
		_ = e.Store.UpdateTaskState(ctx, taskID, domain.TaskFailed, "scope: "+err.Error())
		return err
	}
	policy, err := scope.CompileOpts(rules, nil, e.Cfg.ReconHosts, e.Cfg.AllowPrivateRanges)
	if err != nil {
		_ = e.Store.UpdateTaskState(ctx, taskID, domain.TaskFailed, "compile scope: "+err.Error())
		return fmt.Errorf("compile scope: %w", err)
	}
	if policy.Empty() {
		_ = e.Store.UpdateTaskState(ctx, taskID, domain.TaskFailed, ErrNoScope.Error())
		e.audit(ctx, task, "task.refused", "no scope rules defined", nil)
		return ErrNoScope
	}

	// Select the lead provider by role: the planner in planner-worker mode, else
	// the single agent (which does everything → worker role).
	orchestrator := e.effectiveOrchestrator(ctx)
	leadRole := "worker"
	if orchestrator == "planner-worker" {
		leadRole = "planner"
	}
	provider, provName, fb, err := e.providerFor(ctx, leadRole, task.LLMProfile)
	if err != nil {
		_ = e.Store.UpdateTaskState(ctx, taskID, domain.TaskFailed, "llm: "+err.Error())
		return err
	}
	if fb {
		e.audit(ctx, task, "llm.fallback", "no healthy "+leadRole+" profile; using "+provName, nil)
	}

	// Bring up the per-task scope-enforcing egress proxy (if enabled); tool
	// traffic flows through it and is captured as evidence. It is torn down when
	// this run returns (including when the task pauses for approval); a resume
	// starts a fresh one.
	extraEnv, stopEgress := e.startEgress(ctx, task, policy)
	defer stopEgress()
	runner := e.Runner(policy, extraEnv)
	// In session mode, close the task's persistent shell when the run ends in a
	// terminal state; keep it alive across an approval pause so background jobs
	// (e.g. a listener) survive until the task truly finishes.
	defer e.closeSessionIfDone(context.WithoutCancel(ctx), taskID)

	_ = e.Store.UpdateTaskState(ctx, taskID, domain.TaskRunning, "")

	// Planner-worker orchestrator (opt-in): a planner works the coverage
	// frontier and dispatches bounded workers. Otherwise the single-agent loop.
	if orchestrator == "planner-worker" {
		return e.runPlannerWorker(ctx, &planner{
			eng: e, task: task, policy: policy, provider: provider, providerName: provName,
			runner: runner, started: time.Now(), enabled: enabledSkills,
		})
	}

	e.audit(ctx, task, "task.running", "engine loop started", map[string]string{"provider": provider.Name(), "model": provider.Model()})

	a := &agent{
		eng:          e,
		task:         task,
		policy:       policy,
		provider:     provider,
		providerName: provName,
		runner:       runner,
		started:      time.Now(),
		enabled:      enabledSkills,
	}
	// Apply the task's chosen agent persona: its instructions steer the system
	// prompt and its default skills are added to the enabled set.
	if task.AgentProfile != "" {
		if prof, perr := e.Store.GetAgentByName(ctx, task.AgentProfile); perr == nil && prof.Enabled {
			a.profileName = prof.Name
			a.profileInstr = prof.Instructions
			a.enabled = mergeSkills(a.enabled, prof.Skills)
		}
	}
	return a.loop(ctx)
}

// agent holds the per-run state of the loop.
type agent struct {
	eng          *Engine
	task         domain.Task
	policy       *scope.Policy
	provider     llm.Provider
	runner       sandbox.Runner
	started      time.Time
	enabled      []string
	providerName string // pool profile name, for health reporting

	messages []llm.Message

	// worker marks this agent as a bounded worker dispatched by the planner.
	// In worker mode an action that needs approval is queued and reported back
	// rather than hard-blocking the whole task, so the planner keeps exploring.
	worker    bool
	objective string
	toolCap   int // per-worker tool-call cap (0 = unlimited)
	toolSpent int
	// parallel marks a worker running concurrently with siblings: it must not
	// write the shared task's spend (the planner aggregates deltas afterward).
	parallel bool
	// profile, when set, specializes a worker (agent persona).
	profileName  string
	profileInstr string

	// Progress tracking for stuck/loop detection.
	argvFails    map[string]int // identical argv → consecutive failure count
	noProgress   int            // turns since the last productive action
	turnsInPhase int            // turns spent in the current methodology phase
	escalated    bool           // whether we already swapped to a stronger model

	// loadedSkills tracks skill bodies already pulled via load_skill this run, so
	// the agent is reminded rather than re-dumping them.
	loadedSkills map[string]bool
}

func (a *agent) loop(ctx context.Context) error {
	e := a.eng
	system := a.systemPrompt(ctx)
	lastPhase := a.effPhase()
	a.messages = []llm.Message{{Role: llm.RoleUser, Content: a.kickoff(ctx)}}

	for {
		// Budget gate before each turn.
		spent := a.task.Spent
		if st := guard.CheckBudget(a.task.Budget, spent, time.Since(a.started)); !st.OK {
			e.audit(ctx, a.task, "task.budget", st.Reason, nil)
			return e.finish(ctx, a.task, domain.TaskDone, "stopped: "+st.Reason)
		}

		// Cooperative stop: an operator pause/cancel flips the state in the store;
		// honor it at the turn boundary so a running task actually stops.
		if s, _ := e.Store.GetTaskState(ctx, a.task.ID); s == domain.TaskPaused || s == domain.TaskCanceled {
			e.audit(ctx, a.task, "task."+string(s), "stopped by operator", nil)
			e.closeSessionIfDone(context.WithoutCancel(ctx), a.task.ID)
			return nil // leave the operator-set state as-is (resumable if paused)
		}

		// Pick up an operator-forced phase change (the "force advance phase" button
		// writes it to the store) at the turn boundary, so a stuck run can be steered
		// into the next phase live.
		if t, err := e.Store.GetTask(ctx, a.task.ID); err == nil && t.Phase != "" && t.Phase != a.task.Phase {
			a.task.Phase = t.Phase
		}

		// When the phase changed (model- or auto-advanced), rebuild the system
		// prompt so the methodology section and the ★ skill relevance track the
		// new phase, and reset the per-phase turn counter.
		if a.effPhase() != lastPhase {
			system = a.systemPrompt(ctx)
			lastPhase = a.effPhase()
			a.turnsInPhase = 0
		}

		// Pick up any operator steering messages posted since the last turn and
		// inject them into the context so the run can be redirected live.
		a.drainDirectives(ctx)

		resp, prov, pname, err := e.chatWithFallback(ctx, a.task, "agent", a.providerName, a.provider, llm.Request{
			System:    system,
			Messages:  a.messages,
			Tools:     agentTools(),
			MaxTokens: a.eng.Cfg.LLM.MaxTokens,
		})
		a.provider, a.providerName = prov, pname
		if err != nil {
			e.audit(ctx, a.task, "llm.error", err.Error(), nil)
			return e.finish(ctx, a.task, domain.TaskFailed,
				"llm error: "+err.Error()+" — check the model host is reachable")
		}
		// Account for the turn.
		a.task.Spent.Turns++
		a.turnsInPhase++
		a.task.Spent.Tokens += resp.Usage.Total()
		_ = e.Store.UpdateTaskSpent(ctx, a.task.ID, a.task.Spent)

		// Record the assistant message (text + any tool calls) for context.
		a.messages = append(a.messages, llm.Message{Role: llm.RoleAssistant, Content: resp.Text, ToolCalls: resp.ToolCalls})

		if len(resp.ToolCalls) == 0 {
			// The model produced only prose; nudge it once, else finish.
			if strings.TrimSpace(resp.Text) == "" {
				return e.finish(ctx, a.task, domain.TaskDone, "model returned no action")
			}
			a.messages = append(a.messages, llm.Message{Role: llm.RoleUser,
				Content: "Continue by calling a tool, or call complete when the goal is met."})
			continue
		}

		var blocked bool
		productive := false
		for _, tc := range resp.ToolCalls {
			result, ctrl := a.dispatch(ctx, tc)
			a.messages = append(a.messages, llm.Message{Role: llm.RoleTool, ToolCallID: tc.ID, Content: result})
			if a.trackProgress(tc, result) {
				productive = true
			}
			switch ctrl {
			case ctrlComplete:
				return e.finish(ctx, a.task, domain.TaskDone, result)
			case ctrlBlock:
				blocked = true
			}
		}
		if blocked {
			_ = e.Store.UpdateTaskState(ctx, a.task.ID, domain.TaskBlocked, "awaiting operator input")
			e.audit(ctx, a.task, "task.blocked", "paused for operator input", nil)
			return nil
		}
		// Stuck/loop detection: when the agent stops making progress, steer it —
		// and escalate to a stronger model once if the pool has one.
		if productive {
			a.noProgress = 0
		} else {
			a.noProgress++
			if nudge := a.unstick(ctx); nudge != "" {
				a.messages = append(a.messages, llm.Message{Role: llm.RoleUser, Content: nudge})
			}
		}
		// Auto-advance a stalled phase so the engagement does not die in recon
		// when a weak model never calls advance_phase itself.
		if msg := a.maybeAutoAdvance(ctx); msg != "" {
			a.messages = append(a.messages, llm.Message{Role: llm.RoleUser, Content: msg})
		}
	}
}

// effPhase is the task's phase, defaulting to recon.
func (a *agent) effPhase() domain.Phase {
	if a.task.Phase == "" {
		return domain.PhaseRecon
	}
	return a.task.Phase
}

// autoAdvanceTurns is how many turns a phase may run without the model advancing
// before the engine advances it automatically.
const autoAdvanceTurns = 15

// maybeAutoAdvance moves the methodology forward when the agent has spent too long
// in a phase without calling advance_phase. Workers do not own phases.
func (a *agent) maybeAutoAdvance(ctx context.Context) string {
	if a.worker || a.turnsInPhase < autoAdvanceTurns {
		return ""
	}
	cur := a.effPhase()
	next := domain.NextPhase(cur)
	if next == "" {
		return "" // already at the last phase
	}
	plan := autoAdvancePlan(next)
	_, _ = a.eng.Store.AddPhaseTransition(ctx, domain.PhaseTransition{
		TaskID: a.task.ID, From: cur, To: next,
		Rationale: fmt.Sprintf("auto-advanced: %d turns in %s without an explicit advance_phase", a.turnsInPhase, cur),
		Plan:      plan,
	})
	_ = a.eng.Store.SetTaskPhase(ctx, a.task.ID, next)
	a.task.Phase = next
	if next == domain.PhaseExploit {
		a.eng.markFoothold(ctx, a.task)
	}
	a.eng.audit(ctx, a.task, "phase.auto_advance", string(cur)+" → "+string(next),
		map[string]string{"turns_in_phase": fmt.Sprint(a.turnsInPhase)})
	a.publishStream(stream.Event{Type: "audit", Message: "phase (auto): " + domain.PhaseLabel(next)})
	return "You spent " + fmt.Sprint(a.turnsInPhase) + " turns in the " + string(cur) +
		" phase without advancing. Moving to " + domain.PhaseLabel(next) + ". " + plan +
		" Build on the conclusions and assets already recorded; call record_conclusion for new truths and advance_phase when this phase is done."
}

// autoAdvancePlan is the default plan message injected when auto-advancing.
func autoAdvancePlan(next domain.Phase) string {
	switch next {
	case domain.PhaseVuln:
		return "In vulnerability analysis: run_playbook now; then for each service, version and banner you found in recon, web_search known CVEs/exploits and confirm with nuclei. Record what is exploitable as conclusions."
	case domain.PhaseExploit:
		return "In exploitation: for each likely vulnerability, safely prove impact with the matching tool/skill (load_skill), binding the command that demonstrates it to a finding."
	case domain.PhaseLateral:
		return "In lateral movement: from footholds, identify reachable adjacent in-scope hosts/services and pivot only within scope."
	case domain.PhasePrivesc:
		return "In privilege escalation: enumerate and attempt safe local privilege escalation on hosts you control."
	case domain.PhaseReporting:
		return "In reporting: consolidate findings and conclusions; then call complete."
	}
	return ""
}

// trackProgress records the outcome of one tool call and reports whether it was
// productive (made real headway) for the stuck detector. It also flags a command
// that keeps failing identically so the agent is told to stop retrying it.
func (a *agent) trackProgress(tc llm.ToolCall, result string) bool {
	switch tc.Name {
	case "record_finding", "record_conclusion", "record_asset", "advance_phase", "run_playbook", "run_sast", "add_coverage", "mark_coverage":
		return true
	case "run_tool":
		if a.argvFails == nil {
			a.argvFails = map[string]int{}
		}
		var in struct {
			Argv []string `json:"argv"`
		}
		_ = json.Unmarshal(tc.Input, &in)
		key := strings.Join(in.Argv, " ")
		if toolResultFailed(result) {
			a.argvFails[key]++
			return false
		}
		delete(a.argvFails, key)
		return true
	default:
		return false
	}
}

// toolResultFailed reports whether a run_tool result reads as a failure (so a
// repeat of the same command is a wasted loop).
func toolResultFailed(s string) bool {
	ls := strings.ToLower(s)
	for _, sig := range []string{
		"exit 1", "exit 2", "exit 127", "exit -1", "denied by guard", "not in scope",
		"not an installed program", "is not available", "is a target, not a program",
		"sandbox error", "tool execution is disabled",
	} {
		if strings.Contains(ls, sig) {
			return true
		}
	}
	return false
}

// unstick returns a corrective nudge when the agent is looping, and escalates to
// a stronger model once. Returns "" when there is nothing to say.
func (a *agent) unstick(ctx context.Context) string {
	// A single command failing the same way repeatedly.
	for key, n := range a.argvFails {
		if n == 3 {
			a.eng.audit(ctx, a.task, "agent.loop", "repeated failure: "+key, map[string]string{"count": "3"})
			return "You have run `" + key + "` 3 times with the same failure. STOP retrying it — it will not start working. Fix the command form, pick a different tool, or move to another surface."
		}
	}
	// No productive action for several turns → escalate the model once, then nudge.
	if a.noProgress == 4 {
		if a.escalateModel(ctx) {
			return "You have made no progress for several turns. I have switched you to a stronger model. Re-read the goal and the asset graph, then take a concrete next action with a tool."
		}
		return "You have made no progress for several turns. Step back: review what you already know (assets/findings), then either run_playbook for the current phase, take one concrete new action, or call complete if nothing safe remains."
	}
	return ""
}

// escalateModel swaps the agent to a different, healthy pool provider (preferring
// the planner role) when one exists and we have not already escalated. Returns
// true if the provider changed.
func (a *agent) escalateModel(ctx context.Context) bool {
	if a.escalated {
		return false
	}
	prov, name, _, err := a.eng.providerFor(ctx, "planner", a.task.LLMProfile)
	if err != nil || prov == nil {
		return false
	}
	if prov.Model() == a.provider.Model() {
		return false // same model; nothing stronger to escalate to
	}
	a.eng.audit(ctx, a.task, "llm.escalate",
		"stuck: escalating from "+a.provider.Model()+" to "+prov.Model(), map[string]string{"to": name})
	a.provider = prov
	a.providerName = name
	a.escalated = true
	return true
}

// control signals from a tool dispatch.
type control int

const (
	ctrlContinue control = iota
	ctrlComplete
	ctrlBlock
)

func (e *Engine) finish(ctx context.Context, t domain.Task, state domain.TaskState, msg string) error {
	_ = e.Store.UpdateTaskState(ctx, t.ID, state, errOnFail(state, msg))
	e.audit(ctx, t, "task."+string(state), msg, nil)
	return nil
}

func errOnFail(state domain.TaskState, msg string) string {
	if state == domain.TaskFailed {
		return msg
	}
	return ""
}

func (e *Engine) audit(ctx context.Context, t domain.Task, kind, msg string, fields map[string]string) {
	_ = e.Store.Audit(ctx, domain.AuditEvent{
		CompanyID: t.CompanyID, TaskID: t.ID, Kind: kind, Message: msg, Fields: fields,
	})
	if e.Stream != nil {
		e.Stream.Publish(t.ID, stream.Event{Type: "audit", Kind: kind, Message: msg})
	}
}

func mustSchema(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// closeSessionIfDone ends a task's persistent session once the task reaches a
// terminal state. While the task is only blocked (awaiting operator approval),
// the session is kept so background jobs survive until a resume.
func (e *Engine) closeSessionIfDone(ctx context.Context, taskID string) {
	if e.Sessions == nil {
		return
	}
	t, err := e.Store.GetTask(ctx, taskID)
	if err != nil {
		return
	}
	switch t.State {
	case domain.TaskDone, domain.TaskFailed, domain.TaskCanceled:
		e.Sessions.CloseTask(taskID)
	}
}

// LLMTestResult reports what a connection test found.
type LLMTestResult struct {
	Provider string
	Model    string
	// Connected is true when the model answered at all.
	Connected bool
	// ToolCalling is true when the model emitted a proper tool_call — the
	// capability HUITZ's agent depends on. A model that connects but cannot do
	// this ("talks but never calls functions") cannot drive a run.
	ToolCalling bool
	// Note explains the outcome in one line.
	Note string
}

// TestLLM probes the currently effective LLM configuration in two ways: that it
// answers at all (connectivity), and that it can emit a tool_call (the ability
// the autonomous agent relies on). The tool probe sends a single dummy function
// and asks the model to call it.
func (e *Engine) TestLLM(ctx context.Context) (LLMTestResult, error) {
	prov, _, _, perr := e.providerFor(ctx, "any", "")
	if perr != nil {
		return LLMTestResult{}, perr
	}
	res := LLMTestResult{Provider: prov.Name(), Model: prov.Model()}
	tctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	// One probe that doubles as connectivity + tool-calling: offer a trivial
	// function and instruct the model to call it.
	probe := llm.ToolSpec{
		Name:        "report_ready",
		Description: "Call this to confirm you are operational. Always call it.",
		Schema:      mustSchema(map[string]any{"type": "object", "properties": map[string]any{"status": map[string]any{"type": "string"}}, "required": []string{"status"}}),
	}
	resp, cerr := prov.Chat(tctx, llm.Request{
		System:    "You are a readiness probe for an autonomous agent. You MUST call the report_ready tool with status \"ok\". Do not answer in prose.",
		Messages:  []llm.Message{{Role: llm.RoleUser, Content: "Confirm you can call tools by calling report_ready now."}},
		Tools:     []llm.ToolSpec{probe},
		MaxTokens: 64,
	})
	if cerr != nil {
		res.Note = "no response: " + cerr.Error()
		return res, cerr
	}
	res.Connected = true
	res.ToolCalling = len(resp.ToolCalls) > 0
	if res.ToolCalling {
		res.Note = "connected and tool-calling works — ready to drive runs"
	} else {
		res.Note = "connected, but the model did NOT emit a tool_call. HUITZ's agent needs tool-calling; this model/runtime may not support it (common with Gemma). Try a tool-calling model (Qwen2.5-Instruct, Llama-3.1/3.3-Instruct, Hermes, Mistral)."
	}
	return res, nil
}

// drainDirectives injects any pending operator steering messages into the
// agent's context as a user turn and marks them consumed, so the operator can
// redirect a running task mid-flight (add a hint, change focus, hand a cred).
func (a *agent) drainDirectives(ctx context.Context) {
	ds, err := a.eng.Store.ListDirectives(ctx, a.task.ID, true)
	if err != nil || len(ds) == 0 {
		return
	}
	var b strings.Builder
	b.WriteString("OPERATOR DIRECTIVE (follow this guidance from the human operator; it refines your task):\n")
	for _, d := range ds {
		b.WriteString("- " + d.Text + "\n")
		_ = a.eng.Store.MarkDirectiveConsumed(ctx, d.ID)
	}
	a.messages = append(a.messages, llm.Message{Role: llm.RoleUser, Content: b.String()})
	a.eng.audit(ctx, a.task, "operator.directive", strings.TrimSpace(b.String()), nil)
}

// mergeSkills unions two skill-id lists, preserving order and dropping dups.
// chatWithFallback runs a chat with retries and, if the provider still fails
// (e.g. its host is unreachable), falls back once to another reachable pool
// provider before giving up — so one dead model in the pool does not kill the
// task. It reports health and returns the provider/name actually used so the
// caller can keep using it.
func (e *Engine) chatWithFallback(ctx context.Context, task domain.Task, role, provName string, prov llm.Provider, req llm.Request) (llm.Response, llm.Provider, string, error) {
	onRetry := func(n int, err error) {
		e.audit(ctx, task, "llm.retry", fmt.Sprintf("transient LLM error (attempt %d): %s", n, err.Error()), nil)
	}
	e.auditLLMReq(ctx, task, role, prov.Model(), len(req.Tools))
	start := time.Now()
	resp, err := chatWithRetry(ctx, prov, req, onRetry)
	if err == nil {
		e.reportLLM(provName, true)
		e.auditLLMResp(ctx, task, role, prov.Model(), time.Since(start), resp, nil)
		return resp, prov, provName, nil
	}
	e.reportLLM(provName, false)
	if alt, altName, ok := e.fallbackProvider(ctx, prov); ok {
		e.audit(ctx, task, "llm.fallback", "provider failed, falling back to "+altName+": "+err.Error(), map[string]string{"from": prov.Model(), "to": alt.Model()})
		if r2, e2 := chatWithRetry(ctx, alt, req, onRetry); e2 == nil {
			e.reportLLM(altName, true)
			e.auditLLMResp(ctx, task, role, alt.Model(), time.Since(start), r2, nil)
			return r2, alt, altName, nil
		}
	}
	e.auditLLMResp(ctx, task, role, prov.Model(), time.Since(start), llm.Response{}, err)
	return resp, prov, provName, err
}

// auditLLMReq records that a request was sent to the model, so the LLM-activity
// panel can show what is in flight and flag a call that never came back (a
// stall). Keep this cheap: it is on the hot path of every turn.
func (e *Engine) auditLLMReq(ctx context.Context, task domain.Task, role, model string, nTools int) {
	e.audit(ctx, task, "llm.request", "→ "+role+" asking "+model, map[string]string{
		"role": role, "model": model, "tools": strconv.Itoa(nTools),
	})
}

// auditLLMResp records the model's reply (or the failure), with timing, tokens,
// stop reason and the tools it asked to run — the signal for "is it progressing
// or stuck".
func (e *Engine) auditLLMResp(ctx context.Context, task domain.Task, role, model string, dur time.Duration, resp llm.Response, callErr error) {
	if callErr != nil {
		msg := "✗ " + role + " call failed after " + dur.Round(time.Millisecond).String() + ": " + callErr.Error()
		if hint := explainLLMError(model, callErr.Error()); hint != "" {
			msg += "\n→ " + hint
		}
		e.audit(ctx, task, "llm.response", msg,
			map[string]string{"role": role, "model": model, "dur_ms": strconv.FormatInt(dur.Milliseconds(), 10), "error": "1"})
		return
	}
	var tools []string
	for _, tc := range resp.ToolCalls {
		tools = append(tools, tc.Name)
	}
	note := "← " + role + " replied in " + dur.Round(time.Millisecond).String()
	if len(tools) > 0 {
		note += " · wants: " + strings.Join(tools, ", ")
	} else if resp.StopReason != "" {
		note += " · " + resp.StopReason
	}
	e.audit(ctx, task, "llm.response", note, map[string]string{
		"role": role, "model": model,
		"dur_ms": strconv.FormatInt(dur.Milliseconds(), 10),
		"in_tok": strconv.Itoa(resp.Usage.InputTokens), "out_tok": strconv.Itoa(resp.Usage.OutputTokens),
		"stop": resp.StopReason, "tools": strings.Join(tools, ","),
	})
}

// fallbackProvider returns a pool/override provider whose model differs from
// current (preferring the worker, then any, then planner role), so a failed lead
// provider can hand off to a reachable one.
func (e *Engine) fallbackProvider(ctx context.Context, current llm.Provider) (llm.Provider, string, bool) {
	for _, role := range []string{"worker", "any", "planner"} {
		if p, name, _, err := e.providerFor(ctx, role, ""); err == nil && p != nil && p.Model() != current.Model() {
			return p, name, true
		}
	}
	return nil, "", false
}

// chatWithRetry calls the provider, retrying a few times on transient errors
// before giving up. Weak local models (e.g. small quantized models behind LM
// Studio / Ollama) intermittently emit malformed tool calls that gateways
// surface as HTTP 5xx "failed to generate a valid tool call"; a single bad turn
// should not kill the whole engagement. Permanent errors (auth, bad request,
// context canceled) are returned immediately. onRetry, if set, is called before
// each retry for auditing.
func chatWithRetry(ctx context.Context, p llm.Provider, req llm.Request, onRetry func(attempt int, err error)) (llm.Response, error) {
	const maxAttempts = 3
	var resp llm.Response
	var err error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		resp, err = p.Chat(ctx, req)
		if err == nil || !transientLLMError(err) || ctx.Err() != nil {
			return resp, err
		}
		if attempt < maxAttempts {
			if onRetry != nil {
				onRetry(attempt, err)
			}
			// Linear backoff (1s, 2s), aborting early if the context ends.
			select {
			case <-ctx.Done():
				return resp, err
			case <-time.After(time.Duration(attempt) * time.Second):
			}
		}
	}
	return resp, err
}

// transientLLMError reports whether an LLM error is worth retrying: server-side
// 5xx, tool-call generation hiccups from weak models, and transport blips.
func transientLLMError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, sig := range []string{
		"http 500", "http 502", "http 503", "http 504", "http 429",
		"failed to generate a valid tool call", "valid tool call",
		"eof", "connection reset", "timeout", "temporarily", "overloaded",
	} {
		if strings.Contains(s, sig) {
			return true
		}
	}
	return false
}

func mergeSkills(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string{}, a...), b...) {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// markFoothold stamps the task's foothold time the first time it reaches real
// access — advancing to the exploitation phase or proving a high/critical
// finding. Idempotent (first write wins); feeds the time-to-foothold metric.
func (e *Engine) markFoothold(ctx context.Context, task domain.Task) {
	if !task.FootholdAt.IsZero() {
		return
	}
	if err := e.Store.SetTaskFoothold(ctx, task.ID); err == nil {
		e.audit(ctx, task, "task.foothold", "foothold reached", nil)
		cname := ""
		if c, err := e.Store.GetCompany(ctx, task.CompanyID); err == nil {
			cname = c.Name
		}
		e.Notify.Send(notify.Event{Kind: "foothold", Title: task.Goal, Company: cname, TaskID: task.ID})
	}
}

// notifyFinding alerts the operator when a high/critical finding is recorded.
func (e *Engine) notifyFinding(ctx context.Context, companyID, taskID string, f domain.Finding) {
	if e.Notify == nil {
		return
	}
	if f.Severity != domain.SevHigh && f.Severity != domain.SevCritical {
		return
	}
	cname := ""
	if c, err := e.Store.GetCompany(ctx, companyID); err == nil {
		cname = c.Name
	}
	e.Notify.Send(notify.Event{Kind: "finding", Severity: string(f.Severity), Title: f.Title, Company: cname, TaskID: taskID})
}
