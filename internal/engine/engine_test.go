package engine

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fernandocadena/huitz/internal/config"
	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/guard"
	"github.com/fernandocadena/huitz/internal/llm"
	"github.com/fernandocadena/huitz/internal/sandbox"
	"github.com/fernandocadena/huitz/internal/scope"
	"github.com/fernandocadena/huitz/internal/skills"
	"github.com/fernandocadena/huitz/internal/store"
)

// fakeProvider replays a scripted sequence of responses.
type fakeProvider struct {
	responses []llm.Response
	i         int
}

func (f *fakeProvider) Name() string  { return "fake" }
func (f *fakeProvider) Model() string { return "fake-1" }
func (f *fakeProvider) Chat(ctx context.Context, req llm.Request) (llm.Response, error) {
	if f.i >= len(f.responses) {
		return llm.Response{Text: "", StopReason: "end"}, nil
	}
	r := f.responses[f.i]
	f.i++
	return r, nil
}

// fakeRunner returns a canned successful command.
type fakeRunner struct{ lastArgv []string }

func (r *fakeRunner) Run(ctx context.Context, req sandbox.Request) (sandbox.Result, error) {
	r.lastArgv = req.Argv
	return sandbox.Result{Command: domain.Command{
		TaskID: req.TaskID, Argv: req.Argv, ExitCode: 0,
		Stdout: "80/tcp open http\n", StartedAt: time.Now(),
	}}, nil
}

func call(name string, input any) llm.ToolCall {
	b, _ := json.Marshal(input)
	return llm.ToolCall{ID: "tc_" + name, Name: name, Input: b}
}

func TestEngineHappyPath(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	co, _ := st.CreateCompany(ctx, "acme")
	_, _ = st.AddScopeRule(ctx, co.ID, "domain", "example.com", "authorized")
	task, _ := st.CreateTask(ctx, domain.Task{
		CompanyID: co.ID, Goal: "find open web ports",
		Budget: domain.Budget{Turns: 10, ToolCalls: 10, WallClock: time.Minute},
	})

	fp := &fakeProvider{responses: []llm.Response{
		{ToolCalls: []llm.ToolCall{
			call("add_intent", map[string]string{"summary": "scan web ports", "rationale": "map surface"}),
			call("run_tool", map[string]any{"argv": []string{"nmap", "-sT", "example.com"}, "rationale": "port scan"}),
		}, Usage: llm.Usage{InputTokens: 100, OutputTokens: 50}},
		{ToolCalls: []llm.ToolCall{
			call("record_finding", map[string]any{"title": "HTTP exposed", "severity": "info", "summary": "port 80 open", "evidence": "80/tcp open http"}),
		}},
		{ToolCalls: []llm.ToolCall{call("complete", map[string]string{"summary": "done"})}},
	}}

	eng := &Engine{
		Store:    st,
		Cfg:      config.Config{},
		Skills:   skills.NewRegistry(),
		Guard:    guard.Rules{AllowPrefixes: [][]string{{"nmap", "-sT"}}, DenyExecutables: guard.DefaultDenyExecutables},
		Provider: func(string) (llm.Provider, error) { return fp, nil },
		Runner:   func(*scope.Policy, []string) sandbox.Runner { return &fakeRunner{} },
	}

	if err := eng.Run(ctx, task.ID, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}

	got, _ := st.GetTask(ctx, task.ID)
	if got.State != domain.TaskDone {
		t.Fatalf("task state = %s, want done", got.State)
	}
	cmds, _ := st.ListCommands(ctx, task.ID)
	if len(cmds) != 1 || cmds[0].ExitCode != 0 {
		t.Fatalf("expected 1 recorded command, got %d", len(cmds))
	}
	finds, _ := st.ListFindings(ctx, co.ID)
	if len(finds) != 1 || finds[0].Title != "HTTP exposed" {
		t.Fatalf("expected 1 finding, got %d", len(finds))
	}
	intents, _ := st.ListIntents(ctx, task.ID)
	if len(intents) != 1 {
		t.Fatalf("expected 1 intent, got %d", len(intents))
	}
}

// After an allowed tool runs, HUITZ auto-ingests its output into the asset
// graph (scope-filtered).
func TestEngineAutoIngestsAssets(t *testing.T) {
	st, _ := store.Open(filepath.Join(t.TempDir(), "t.db"))
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	_, _ = st.AddScopeRule(ctx, co.ID, "cidr", "203.0.113.0/24", "")
	_, _ = st.AddScopeRule(ctx, co.ID, "domain", "*.example.com", "")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "scan",
		Budget: domain.Budget{Turns: 10, ToolCalls: 10, WallClock: time.Minute}})

	nmapXML := `<nmaprun><host><address addr="203.0.113.5" addrtype="ipv4"/>` +
		`<hostnames><hostname name="web.example.com"/></hostnames>` +
		`<ports><port protocol="tcp" portid="443"><state state="open"/><service name="https"/></port></ports></host></nmaprun>`

	xmlRunner := runnerFunc(func(ctx context.Context, req sandbox.Request) (sandbox.Result, error) {
		return sandbox.Result{Command: domain.Command{TaskID: req.TaskID, Argv: req.Argv, ExitCode: 0, Stdout: nmapXML, StartedAt: time.Now()}}, nil
	})

	fp := &fakeProvider{responses: []llm.Response{
		{ToolCalls: []llm.ToolCall{call("run_tool", map[string]any{"argv": []string{"nmap", "-sT", "-oX", "-", "203.0.113.5"}, "rationale": "scan"})}},
		{ToolCalls: []llm.ToolCall{call("complete", map[string]string{"summary": "done"})}},
	}}
	eng := &Engine{
		Store: st, Cfg: config.Config{}, Skills: skills.NewRegistry(),
		Guard:    guard.Rules{AllowPrefixes: [][]string{{"nmap", "-sT"}}, DenyExecutables: guard.DefaultDenyExecutables},
		Provider: func(string) (llm.Provider, error) { return fp, nil },
		Runner:   func(*scope.Policy, []string) sandbox.Runner { return xmlRunner },
	}
	if err := eng.Run(ctx, task.ID, nil); err != nil {
		t.Fatal(err)
	}
	assets, _ := st.ListAssets(ctx, co.ID)
	var host, dom, svc int
	for _, a := range assets {
		switch a.Kind {
		case domain.AssetHost:
			host++
		case domain.AssetDomain:
			dom++
		case domain.AssetService:
			svc++
		}
	}
	if host != 1 || dom != 1 || svc != 1 {
		t.Fatalf("auto-ingest mismatch: host=%d dom=%d svc=%d (assets=%d)", host, dom, svc, len(assets))
	}
}

// runnerFunc adapts a func to the sandbox.Runner interface.
type runnerFunc func(context.Context, sandbox.Request) (sandbox.Result, error)

func (f runnerFunc) Run(ctx context.Context, req sandbox.Request) (sandbox.Result, error) {
	return f(ctx, req)
}

// An intrusive command with no blessed prefix must block the task for approval,
// and approving it must resume and finish.
func TestEngineApprovalGateBlocksAndResumes(t *testing.T) {
	st, _ := store.Open(filepath.Join(t.TempDir(), "t.db"))
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	_, _ = st.AddScopeRule(ctx, co.ID, "domain", "example.com", "")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "test login",
		Budget: domain.Budget{Turns: 10, ToolCalls: 10, WallClock: time.Minute}})
	// A tech/version fact so the exploit pre-validation passes and the command
	// reaches the approval gate (what this test exercises).
	st.AddConclusion(ctx, domain.Conclusion{TaskID: task.ID, CompanyID: co.ID, Statement: "nginx 1.18.0 on the target", Confidence: "confirmed"})

	fp := &fakeProvider{responses: []llm.Response{
		// Turn 1: an unblessed offensive tool -> needs approval -> blocks.
		{ToolCalls: []llm.ToolCall{call("run_tool", map[string]any{"argv": []string{"sqlmap", "-u", "https://example.com/?id=1"}, "rationale": "sqli"})}},
		// Turn 2 (after resume): complete.
		{ToolCalls: []llm.ToolCall{call("complete", map[string]string{"summary": "done"})}},
	}}
	eng := &Engine{
		Store: st, Cfg: config.Config{}, Skills: skills.NewRegistry(),
		Guard:    guard.NewDefaultRules(),
		Provider: func(string) (llm.Provider, error) { return fp, nil },
		Runner:   func(*scope.Policy, []string) sandbox.Runner { return &fakeRunner{} },
	}

	if err := eng.Run(ctx, task.ID, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}
	got, _ := st.GetTask(ctx, task.ID)
	if got.State != domain.TaskBlocked {
		t.Fatalf("task should be blocked, got %s", got.State)
	}
	pend, _ := st.ListApprovals(ctx, task.ID, true)
	if len(pend) != 1 {
		t.Fatalf("expected 1 pending approval, got %d", len(pend))
	}

	// Operator approves -> command executes, task resumes and completes.
	if err := eng.Decide(ctx, pend[0].ID, true, "operator", nil); err != nil {
		t.Fatalf("Decide: %v", err)
	}
	got, _ = st.GetTask(ctx, task.ID)
	if got.State != domain.TaskDone {
		t.Fatalf("task should be done after approval, got %s", got.State)
	}
	cmds, _ := st.ListCommands(ctx, task.ID)
	if len(cmds) != 1 {
		t.Fatalf("approved command should have run once, got %d commands", len(cmds))
	}
}

// A company with no scope must be refused outright.
func TestEngineRefusesEmptyScope(t *testing.T) {
	st, _ := store.Open(filepath.Join(t.TempDir(), "t.db"))
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "x",
		Budget: domain.Budget{Turns: 5}})
	eng := New(st, config.Config{LLM: config.LLMProfile{Provider: "anthropic", APIKey: "x", Model: "m"}}, skills.NewRegistry())
	if err := eng.Run(ctx, task.ID, nil); err != ErrNoScope {
		t.Fatalf("expected ErrNoScope, got %v", err)
	}
	got, _ := st.GetTask(ctx, task.ID)
	if got.State != domain.TaskFailed {
		t.Fatalf("task should be failed, got %s", got.State)
	}
}

// An IP discovered for an in-scope domain is auto-added to the scope so later
// tools can target it; never-list IPs are not.
func TestAutoScopeResolvedIP(t *testing.T) {
	st, _ := store.Open(filepath.Join(t.TempDir(), "as.db"))
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	_, _ = st.AddScopeRule(ctx, co.ID, "domain", "testfire.net", "")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g",
		Budget: domain.Budget{Turns: 5, ToolCalls: 5, WallClock: time.Minute}})
	rules, _ := st.ListScopeRules(ctx, co.ID)
	policy, _ := scope.Compile(rules, nil)

	eng := &Engine{Store: st}
	nmapXML := `<nmaprun><host><address addr="65.61.137.117" addrtype="ipv4"/>` +
		`<hostnames><hostname name="testfire.net"/></hostnames></host></nmaprun>`
	eng.ingestCommand(ctx, co.ID, task.ID, task.Phase, policy, "nmap", domain.Command{
		TaskID: task.ID, ExitCode: 0, Stdout: nmapXML, StartedAt: time.Now()})

	// The resolved IP is now a scope rule and the live policy allows it.
	rules2, _ := st.ListScopeRules(ctx, co.ID)
	found := false
	for _, r := range rules2 {
		if r.Kind == "cidr" && r.Value == "65.61.137.117/32" {
			found = true
		}
	}
	if !found {
		t.Fatalf("resolved IP not auto-added to scope: %+v", rules2)
	}
	if a, _ := netip.ParseAddr("65.61.137.117"); !policy.AllowIP(a).Allowed {
		t.Fatal("live policy should allow the auto-scoped IP")
	}
}

// TestRetryTask: a task that ended (done/failed/canceled) can be re-run; the
// retry resets the spend counter, records a task.retried audit entry, and
// drives the task to completion again. A still-running/pending task is refused.
func TestRetryTask(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "retry.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	co, _ := st.CreateCompany(ctx, "acme")
	_, _ = st.AddScopeRule(ctx, co.ID, "domain", "example.com", "authorized")
	task, _ := st.CreateTask(ctx, domain.Task{
		CompanyID: co.ID, Goal: "enumerate web",
		Budget: domain.Budget{Turns: 10, ToolCalls: 10, WallClock: time.Minute},
	})
	// Simulate a prior failure with some spend already recorded.
	_ = st.UpdateTaskSpent(ctx, task.ID, domain.Budget{Turns: 5, ToolCalls: 2})
	_ = st.UpdateTaskState(ctx, task.ID, domain.TaskFailed, "llm error: boom")

	newEng := func() *Engine {
		fp := &fakeProvider{responses: []llm.Response{
			{ToolCalls: []llm.ToolCall{call("complete", map[string]string{"summary": "done"})}},
		}}
		return &Engine{
			Store: st, Cfg: config.Config{}, Skills: skills.NewRegistry(),
			Guard:    guard.Rules{DenyExecutables: guard.DefaultDenyExecutables},
			Provider: func(string) (llm.Provider, error) { return fp, nil },
			Runner:   func(*scope.Policy, []string) sandbox.Runner { return &fakeRunner{} },
		}
	}

	if err := newEng().RetryTask(ctx, task.ID, nil); err != nil {
		t.Fatalf("RetryTask: %v", err)
	}
	got, _ := st.GetTask(ctx, task.ID)
	if got.State != domain.TaskDone {
		t.Fatalf("after retry state = %s, want done", got.State)
	}
	if got.Error != "" {
		t.Fatalf("retry should clear prior error, got %q", got.Error)
	}
	// task.retried must be in the audit trail.
	ev, _ := st.ListAudit(ctx, task.ID, 200)
	var retried bool
	for _, e := range ev {
		if e.Kind == "task.retried" {
			retried = true
		}
	}
	if !retried {
		t.Fatal("expected a task.retried audit entry")
	}

	// A running task cannot be retried.
	_ = st.UpdateTaskState(ctx, task.ID, domain.TaskRunning, "")
	if err := newEng().RetryTask(ctx, task.ID, nil); err == nil {
		t.Fatal("retry of a running task should be refused")
	}
}

// TestTaskAgentProfilePersisted: a task created with an agent persona round-trips
// through the store so the single-agent runner can apply it.
func TestTaskAgentProfilePersisted(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "agprof.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	task, _ := st.CreateTask(ctx, domain.Task{
		CompanyID: co.ID, Goal: "x", AgentProfile: "web-breaker",
		Budget: domain.Budget{Turns: 1, ToolCalls: 1, WallClock: time.Minute},
	})
	got, _ := st.GetTask(ctx, task.ID)
	if got.AgentProfile != "web-breaker" {
		t.Fatalf("agent_profile = %q, want web-breaker", got.AgentProfile)
	}
}

func TestMergeSkills(t *testing.T) {
	got := mergeSkills([]string{"a", "b"}, []string{"b", "c", ""})
	want := []string{"a", "b", "c"}
	if len(got) != len(want) {
		t.Fatalf("mergeSkills = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("mergeSkills[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestTransientLLMError(t *testing.T) {
	transient := []string{
		"anthropic: http 500: Failed to generate a valid tool call",
		"openai: http 503: upstream",
		"http 429: rate limited",
		"read tcp: connection reset by peer",
		"context deadline exceeded: timeout",
		"model is overloaded",
	}
	for _, s := range transient {
		if !transientLLMError(errorsNew(s)) {
			t.Errorf("expected transient: %q", s)
		}
	}
	permanent := []string{
		"anthropic: http 401: invalid api key",
		"http 400: bad request",
		"no healthy provider",
	}
	for _, s := range permanent {
		if transientLLMError(errorsNew(s)) {
			t.Errorf("expected permanent: %q", s)
		}
	}
}

func errorsNew(s string) error { return errors.New(s) }

// TestWebPoolRouting: two web-configured profiles with distinct roles route each
// role to its own model, and the orchestrator override is read from the store.
func TestWebPoolRouting(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "pool.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	if err := st.SetLLMProfiles(ctx, []domain.LLMProfile{
		{Name: "brain", Provider: "openai", BaseURL: "http://127.0.0.1:1", Model: "planner-model", Roles: []string{"planner"}},
		{Name: "hands", Provider: "openai", BaseURL: "http://127.0.0.1:2", Model: "worker-model", Roles: []string{"worker"}},
	}); err != nil {
		t.Fatal(err)
	}
	e := &Engine{Store: st, Cfg: config.Config{}}

	p, _, _, err := e.providerFor(ctx, "planner", "")
	if err != nil || p.Model() != "planner-model" {
		t.Fatalf("planner role routed to %v (err %v), want planner-model", p.Model(), err)
	}
	w, _, _, err := e.providerFor(ctx, "worker", "")
	if err != nil || w.Model() != "worker-model" {
		t.Fatalf("worker role routed to %v (err %v), want worker-model", w.Model(), err)
	}

	// Orchestrator override is read from the store, else falls back to config
	// (empty here → the engine treats anything but "planner-worker" as single).
	if got := e.effectiveOrchestrator(ctx); got == "planner-worker" {
		t.Fatalf("default orchestrator = %q, want the empty cfg value", got)
	}
	_ = st.SetOrchestrator(ctx, "planner-worker")
	if got := e.effectiveOrchestrator(ctx); got != "planner-worker" {
		t.Fatalf("orchestrator after override = %q, want planner-worker", got)
	}

	// Removing all profiles drops the pool (falls back to the single provider).
	_ = st.SetLLMProfiles(ctx, nil)
	e.Provider = func(string) (llm.Provider, error) { return &fakeProvider{}, nil }
	if _, ok := e.loadWebPool(ctx); ok {
		t.Fatal("expected no web pool after clearing profiles")
	}
}

// TestAutoApproveLiveToggle: the approval decision re-reads auto-approve live, so
// flipping it ON while the agent already holds a stale OFF copy makes the very
// next gated tool run instead of blocking.
func TestAutoApproveLiveToggle(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "auto.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	co, _ := st.CreateCompany(ctx, "acme")
	_, _ = st.AddScopeRule(ctx, co.ID, "domain", "example.com", "ok")
	task, _ := st.CreateTask(ctx, domain.Task{
		CompanyID: co.ID, Goal: "scan",
		Budget: domain.Budget{Turns: 10, ToolCalls: 10, WallClock: time.Minute},
	})
	eng := &Engine{
		Store: st, Cfg: config.Config{}, Skills: skills.NewRegistry(),
		Guard:    guard.Rules{DenyExecutables: guard.DefaultDenyExecutables}, // no safe prefixes → needs approval
		Provider: func(string) (llm.Provider, error) { return &fakeProvider{}, nil },
		Runner:   func(*scope.Policy, []string) sandbox.Runner { return &fakeRunner{} },
	}

	// Agent holds a STALE copy with auto-approve OFF (as a long-running loop would).
	a := &agent{eng: eng, task: task, policy: &scope.Policy{}, provider: &fakeProvider{}, runner: &fakeRunner{}, started: time.Now()}

	// Operator flips auto-approve ON in the store after the agent started.
	if err := st.SetTaskAutoApprove(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}

	// Dispatching a gated tool now auto-runs (continue), not blocks.
	tc := call("run_tool", map[string]any{"argv": []string{"nmap", "-sV", "example.com"}, "rationale": "scan"})
	_, ctrl := a.dispatch(ctx, tc)
	if ctrl == ctrlBlock {
		t.Fatal("gated tool blocked despite auto-approve flipped ON in the store")
	}
	cmds, _ := st.ListCommands(ctx, task.ID)
	if len(cmds) == 0 {
		t.Fatal("expected the gated command to run under live auto-approve")
	}
	if !a.task.AutoApprove {
		t.Fatal("expected the agent's cached flag to be refreshed to true")
	}
}

func TestPreflightRejectsTargetAsProgram(t *testing.T) {
	st, _ := store.Open(filepath.Join(t.TempDir(), "pf.db"))
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	_, _ = st.AddScopeRule(ctx, co.ID, "domain", "example.com", "ok")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "x",
		Budget: domain.Budget{Turns: 5, ToolCalls: 5, WallClock: time.Minute}})
	eng := &Engine{Store: st, Cfg: config.Config{}, Skills: skills.NewRegistry(),
		Guard:  guard.Rules{DenyExecutables: guard.DefaultDenyExecutables},
		Runner: func(*scope.Policy, []string) sandbox.Runner { return &fakeRunner{} }}
	a := &agent{eng: eng, task: task, policy: &scope.Policy{}, runner: &fakeRunner{}, started: time.Now()}

	// URL and bare IP are caught by the always-on format check (exec-independent).
	for _, bad := range []string{"https://telcelel.com/", "http://x/y", "10.0.0.1"} {
		tc := call("run_tool", map[string]any{"argv": []string{bad}, "rationale": "x"})
		msg, ctrl := a.dispatch(ctx, tc)
		if ctrl == ctrlBlock || !strings.Contains(msg, "not a program") {
			t.Errorf("argv[0]=%q should be rejected as a target, got: %q", bad, msg)
		}
	}
	// No command should have been recorded (nothing executed).
	if cmds, _ := st.ListCommands(ctx, task.ID); len(cmds) != 0 {
		t.Fatalf("expected no commands executed, got %d", len(cmds))
	}
}

func TestPreflightProgramGatedByExec(t *testing.T) {
	// With tool-exec disabled, preflight never pre-judges (returns ok).
	e := &Engine{Cfg: config.Config{}}
	if msg, ok := e.preflightProgram("definitely-not-a-real-binary-xyz"); !ok {
		t.Fatalf("exec disabled should skip preflight, got %q", msg)
	}
}

// TestAdvancePhaseAndConclusion: the agent tools record a phase transition (with
// reasoning + plan) and a validated conclusion, and move the task's phase.
func TestAdvancePhaseAndConclusion(t *testing.T) {
	st, _ := store.Open(filepath.Join(t.TempDir(), "mp.db"))
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g",
		Budget: domain.Budget{Turns: 9, ToolCalls: 9, WallClock: time.Minute}})
	eng := &Engine{Store: st, Cfg: config.Config{}, Skills: skills.NewRegistry()}
	a := &agent{eng: eng, task: task, policy: &scope.Policy{}, started: time.Now()}

	// Missing plan → rejected (reasoning is mandatory at the boundary).
	if msg, _ := a.dispatch(ctx, call("advance_phase", map[string]string{"to": "vuln-analysis", "rationale": "mapped"})); !strings.Contains(msg, "needs both") {
		t.Fatalf("advance_phase without plan should be rejected, got %q", msg)
	}
	// Valid transition.
	a.dispatch(ctx, call("advance_phase", map[string]string{"to": "vuln-analysis", "rationale": "surface mapped", "plan": "run nuclei"}))
	if got, _ := st.GetTask(ctx, task.ID); got.Phase != domain.PhaseVuln {
		t.Fatalf("phase = %q, want vuln-analysis", got.Phase)
	}
	if ts, _ := st.ListPhaseTransitions(ctx, task.ID); len(ts) != 1 {
		t.Fatalf("transitions = %d, want 1", len(ts))
	}
	// Conclusion saved under the current phase.
	a.dispatch(ctx, call("record_conclusion", map[string]string{"statement": "admin panel at /wp-admin", "confidence": "confirmed", "basis": "200 OK"}))
	cs, _ := st.ListConclusions(ctx, task.ID)
	if len(cs) != 1 || cs[0].Phase != domain.PhaseVuln || cs[0].Confidence != "confirmed" {
		t.Fatalf("conclusion not saved correctly: %+v", cs)
	}
}

// TestRunPlaybookExecutesPhaseSteps: run_playbook builds targets from scope+assets
// and runs the recon steps through the normal path (fakeRunner), recording commands.
func TestRunPlaybookExecutesPhaseSteps(t *testing.T) {
	st, _ := store.Open(filepath.Join(t.TempDir(), "pb.db"))
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	_, _ = st.AddScopeRule(ctx, co.ID, "domain", "*.example.com", "ok")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g", AutoApprove: true,
		Budget: domain.Budget{Turns: 50, ToolCalls: 50, WallClock: time.Minute}})

	// Targets: wildcard domain → bare "example.com"; default https URL added.
	eng := &Engine{Store: st, Cfg: config.Config{AllowToolExec: false}, Skills: skills.NewRegistry(),
		Guard:  guard.Rules{DenyExecutables: guard.DefaultDenyExecutables},
		Runner: func(*scope.Policy, []string) sandbox.Runner { return &fakeRunner{} }}
	tg := eng.buildTargets(ctx, co.ID, task.ID)
	if len(tg.Domains) != 1 || tg.Domains[0] != "example.com" {
		t.Fatalf("buildTargets domains = %v, want [example.com]", tg.Domains)
	}
	foundURL := false
	for _, u := range tg.WebURLs {
		if u == "https://example.com" {
			foundURL = true
		}
	}
	if !foundURL {
		t.Fatalf("buildTargets should add https://example.com, got %v", tg.WebURLs)
	}

	a := &agent{eng: eng, task: task, policy: &scope.Policy{}, runner: &fakeRunner{}, started: time.Now()}
	msg, ctrl := a.doRunPlaybook(ctx, mustJSONRaw(map[string]string{"phase": "recon"}))
	if ctrl == ctrlBlock {
		t.Fatalf("playbook should not block under auto-approve: %s", msg)
	}
	cmds, _ := st.ListCommands(ctx, task.ID)
	if len(cmds) == 0 {
		t.Fatalf("expected playbook to run commands, got 0; msg=%s", msg)
	}
}

func mustJSONRaw(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

func TestToolResultFailedAndProgress(t *testing.T) {
	fails := []string{"exit 1", "DENIED by guard: x", "'crt.sh' is not available", "host not in scope: 1.2.3.4"}
	for _, s := range fails {
		if !toolResultFailed(s) {
			t.Errorf("should be failure: %q", s)
		}
	}
	if toolResultFailed("80/tcp open http\nexit 0") {
		t.Error("exit 0 output should not be a failure")
	}
	a := &agent{}
	// record_finding is always productive.
	if !a.trackProgress(call("record_finding", map[string]any{"title": "x"}), "ok") {
		t.Error("record_finding should be productive")
	}
	// a failing run_tool is not productive and increments the fail counter.
	tc := call("run_tool", map[string]any{"argv": []string{"nmap", "x"}})
	if a.trackProgress(tc, "exit 1") {
		t.Error("failing run_tool should not be productive")
	}
	if a.argvFails["nmap x"] != 1 {
		t.Fatalf("fail counter = %d, want 1", a.argvFails["nmap x"])
	}
	// a succeeding run of the same argv clears it.
	if !a.trackProgress(tc, "80/tcp open") {
		t.Error("succeeding run_tool should be productive")
	}
	if a.argvFails["nmap x"] != 0 {
		t.Errorf("fail counter should reset, got %d", a.argvFails["nmap x"])
	}
}

func TestUnstickRepeatedFailure(t *testing.T) {
	a := &agent{eng: &Engine{Store: mustStore(t)}, task: domain.Task{ID: "t1"}, argvFails: map[string]int{"nmap x": 3}}
	msg := a.unstick(context.Background())
	if !strings.Contains(msg, "STOP retrying") {
		t.Fatalf("expected stop-retrying nudge, got %q", msg)
	}
}

func mustStore(t *testing.T) *store.Store {
	st, err := store.Open(filepath.Join(t.TempDir(), "u.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// TestFindingProofGate: a high/critical finding without proof is rejected; with a
// command_id it records.
func TestFindingProofGate(t *testing.T) {
	st := mustStore(t)
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g"})
	a := &agent{eng: &Engine{Store: st}, task: task}

	// No proof → rejected, nothing stored.
	msg, _ := a.doRecordFinding(ctx, mustJSONRaw(map[string]any{
		"title": "RCE", "severity": "critical", "summary": "looks bad"}))
	if !strings.Contains(msg, "needs proof") {
		t.Fatalf("expected proof-gate rejection, got %q", msg)
	}
	if fs, _ := st.ListFindings(ctx, co.ID); len(fs) != 0 {
		t.Fatalf("no finding should be stored, got %d", len(fs))
	}
	// With a command_id → recorded.
	msg2, _ := a.doRecordFinding(ctx, mustJSONRaw(map[string]any{
		"title": "RCE", "severity": "critical", "summary": "proven", "command_ids": []string{"cmd1"}}))
	if !strings.Contains(msg2, "finding recorded") {
		t.Fatalf("expected record with proof, got %q", msg2)
	}
	// Low severity needs no proof gate.
	msg3, _ := a.doRecordFinding(ctx, mustJSONRaw(map[string]any{
		"title": "info leak", "severity": "low", "summary": "x"}))
	if !strings.Contains(msg3, "finding recorded") {
		t.Fatalf("low severity should record without proof, got %q", msg3)
	}
}

// TestChatWithFallback: when the primary provider errors, it falls back to a
// reachable pool provider and returns that one.
func TestChatWithFallback(t *testing.T) {
	st := mustStore(t)
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g"})

	// Primary always errors; a worker-role pool member answers.
	good := &fakeNamed{fakeProvider{responses: []llm.Response{{Text: "ok"}}}, "good-model"}
	e := &Engine{Store: st, Cfg: config.Config{}}
	e.Provider = func(string) (llm.Provider, error) { return good, nil } // used as the fallback via providerFor
	bad := &errProvider{model: "bad-model"}

	resp, prov, name, err := e.chatWithFallback(ctx, task, "agent", "bad", bad, llm.Request{})
	if err != nil {
		t.Fatalf("fallback should succeed via the pool, got err %v", err)
	}
	if prov.Model() != "good-model" || resp.Text != "ok" {
		t.Fatalf("expected fallback to good-model, got %s / %q (name %s)", prov.Model(), resp.Text, name)
	}
}

type fakeNamed struct {
	fakeProvider
	model string
}

func (f *fakeNamed) Name() string  { return "fake" }
func (f *fakeNamed) Model() string { return f.model }

type errProvider struct{ model string }

func (e *errProvider) Name() string  { return "err" }
func (e *errProvider) Model() string { return e.model }
func (e *errProvider) Chat(context.Context, llm.Request) (llm.Response, error) {
	return llm.Response{}, errors.New("dial tcp: no route to host")
}

func TestPreflightWordlist(t *testing.T) {
	// Inline list → rejected.
	if m := preflightWordlist([]string{"ffuf", "-u", "https://x/FUZZ", "-w", "admin,login,manage"}); !strings.Contains(m, "expects a wordlist FILE") {
		t.Fatalf("inline -w should be rejected, got %q", m)
	}
	// A real file path → allowed.
	if m := preflightWordlist([]string{"ffuf", "-u", "https://x/FUZZ", "-w", "/usr/share/wordlists/dirb/common.txt"}); m != "" {
		t.Fatalf("file path -w should pass, got %q", m)
	}
	// ffuf file:KEYWORD form with a path → allowed.
	if m := preflightWordlist([]string{"ffuf", "-w", "/tmp/w.txt:FUZZ", "-u", "https://x/FUZZ"}); m != "" {
		t.Fatalf("file:KEYWORD should pass, got %q", m)
	}
	// Non-wordlist tool → ignored.
	if m := preflightWordlist([]string{"nmap", "-w", "x,y"}); m != "" {
		t.Fatalf("non-wordlist tool should be ignored, got %q", m)
	}
}

func TestSkillsIndexAndLoad(t *testing.T) {
	reg := skills.NewRegistry()
	reg.Add(skills.Skill{ID: "offensive-sqli", Name: "SQL Injection", Phase: "exploitation", Description: "find and exploit SQLi", Offensive: true, Body: "STEP 1: test quotes. STEP 2: sqlmap."})
	reg.Add(skills.Skill{ID: "subdomain-enum", Name: "Subdomain enum", Phase: "recon", Description: "enumerate subdomains", Body: "use subfinder + amass"})
	eng := &Engine{Skills: reg, Cfg: config.Config{}, Store: mustStore(t)}
	a := &agent{eng: eng, enabled: []string{"offensive-sqli", "subdomain-enum"},
		task: domain.Task{ID: "t1", Phase: domain.PhaseRecon}}

	idx := a.enabledSkillsText()
	if !strings.Contains(idx, "You have 2 skills") {
		t.Fatalf("index should state the count: %q", idx)
	}
	// In recon, the recon skill is starred, the sqli one is not.
	if !strings.Contains(idx, "subdomain-enum (recon) ★") {
		t.Errorf("recon skill should be starred in recon phase:\n%s", idx)
	}
	if strings.Contains(idx, "offensive-sqli (exploitation) ★") {
		t.Errorf("sqli skill should NOT be starred in recon phase:\n%s", idx)
	}
	// Bodies are NOT dumped in the index.
	if strings.Contains(idx, "sqlmap") {
		t.Error("index must not contain skill bodies")
	}

	// load_skill returns the body of an enabled skill only.
	out, _ := a.doLoadSkill(context.Background(), mustJSONRaw(map[string]string{"id": "offensive-sqli"}))
	if !strings.Contains(out, "sqlmap") {
		t.Fatalf("load_skill should return the body, got %q", out)
	}
	if !a.loadedSkills["offensive-sqli"] {
		t.Error("loaded skill should be tracked")
	}
	// A non-enabled id is refused.
	out2, _ := a.doLoadSkill(context.Background(), mustJSONRaw(map[string]string{"id": "offensive-xss"}))
	if !strings.Contains(out2, "not enabled") {
		t.Fatalf("non-enabled skill should be refused, got %q", out2)
	}
}

// TestMaybeAutoAdvance: after too many turns in a phase without advancing, the
// engine moves to the next phase and records the transition.
func TestMaybeAutoAdvance(t *testing.T) {
	st := mustStore(t)
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g", Phase: domain.PhaseRecon})
	a := &agent{eng: &Engine{Store: st}, task: task, turnsInPhase: autoAdvanceTurns}

	msg := a.maybeAutoAdvance(ctx)
	if msg == "" || a.task.Phase != domain.PhaseVuln {
		t.Fatalf("expected auto-advance to vuln-analysis, phase=%s msg=%q", a.task.Phase, msg)
	}
	if a.turnsInPhase != autoAdvanceTurns { // reset happens at loop top, not here
		// nothing
	}
	got, _ := st.GetTask(ctx, task.ID)
	if got.Phase != domain.PhaseVuln {
		t.Fatalf("task phase not persisted: %s", got.Phase)
	}
	tr, _ := st.ListPhaseTransitions(ctx, task.ID)
	if len(tr) != 1 || tr[0].To != domain.PhaseVuln {
		t.Fatalf("expected a recorded transition to vuln, got %+v", tr)
	}
	// Below the threshold → no advance.
	b := &agent{eng: &Engine{Store: st}, task: domain.Task{ID: task.ID, CompanyID: co.ID, Phase: domain.PhaseVuln}, turnsInPhase: 3}
	if b.maybeAutoAdvance(ctx) != "" {
		t.Fatal("should not advance below the turn threshold")
	}
	// Workers never auto-advance.
	w := &agent{eng: &Engine{Store: st}, task: domain.Task{ID: task.ID, Phase: domain.PhaseRecon}, turnsInPhase: 99, worker: true}
	if w.maybeAutoAdvance(ctx) != "" {
		t.Fatal("workers must not auto-advance phases")
	}
}

// TestDispatchWorkersParallel: the planner runs two workers on distinct surfaces
// concurrently, de-dups a repeated surface, and aggregates their spend once.
func TestDispatchWorkersParallel(t *testing.T) {
	st := mustStore(t)
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	_, _ = st.AddScopeRule(ctx, co.ID, "domain", "example.com", "ok")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g",
		Budget: domain.Budget{Turns: 100, ToolCalls: 100, WallClock: time.Minute}})

	// Each worker immediately completes with a summary.
	newFake := func() llm.Provider {
		return &fakeProvider{responses: []llm.Response{
			{ToolCalls: []llm.ToolCall{call("complete", map[string]string{"summary": "done surface"})}},
		}}
	}
	policy, _ := scope.Compile([]domain.ScopeRule{{ID: "1", Kind: "domain", Value: "example.com"}}, nil)
	eng := &Engine{
		Store: st, Cfg: config.Config{MaxParallelWorkers: 2}, Skills: skills.NewRegistry(),
		Guard:    guard.Rules{DenyExecutables: guard.DefaultDenyExecutables},
		Provider: func(string) (llm.Provider, error) { return newFake(), nil },
		Runner:   func(*scope.Policy, []string) sandbox.Runner { return &fakeRunner{} },
	}
	p := &planner{eng: eng, task: task, policy: policy, provider: newFake(), providerName: "", started: time.Now()}

	tcs := []llm.ToolCall{
		call("assign_worker", map[string]any{"objective": "probe web", "surface_label": "web"}),
		call("assign_worker", map[string]any{"objective": "probe dns", "surface_label": "dns"}),
		call("assign_worker", map[string]any{"objective": "probe web", "surface_label": "web"}), // dup
	}
	// give the calls stable ids
	tcs[0].ID, tcs[1].ID, tcs[2].ID = "a", "b", "c"

	reports := eng.dispatchWorkersParallel(ctx, p, tcs)
	if !strings.Contains(reports["a"], "done surface") || !strings.Contains(reports["b"], "done surface") {
		t.Fatalf("both distinct workers should report: %+v", reports)
	}
	if !strings.Contains(reports["c"], "skipped") {
		t.Fatalf("duplicate surface should be skipped: %q", reports["c"])
	}
	// Spend aggregated (each worker spent >=1 turn) and persisted.
	got, _ := st.GetTask(ctx, task.ID)
	if got.Spent.Turns < 2 {
		t.Fatalf("aggregated spend should count both workers' turns, got %d", got.Spent.Turns)
	}
}

// TestPauseResumeTask: pause flips to paused; the loop stops at the cooperative
// check; resume continues from the paused state.
func TestPauseResumeTask(t *testing.T) {
	st := mustStore(t)
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	_, _ = st.AddScopeRule(ctx, co.ID, "domain", "example.com", "ok")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g", State: domain.TaskRunning,
		Budget: domain.Budget{Turns: 10, ToolCalls: 10, WallClock: time.Minute}})
	e := &Engine{Store: st, Cfg: config.Config{}, Skills: skills.NewRegistry(),
		Guard:    guard.Rules{DenyExecutables: guard.DefaultDenyExecutables},
		Provider: func(string) (llm.Provider, error) { return &fakeProvider{}, nil },
		Runner:   func(*scope.Policy, []string) sandbox.Runner { return &fakeRunner{} }}

	if err := e.PauseTask(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.GetTask(ctx, task.ID); got.State != domain.TaskPaused {
		t.Fatalf("state = %s, want paused", got.State)
	}
	// The loop's cooperative check returns immediately when paused, leaving state.
	a := &agent{eng: e, task: func() domain.Task { tk, _ := st.GetTask(ctx, task.ID); return tk }(),
		policy: &scope.Policy{}, provider: &fakeProvider{}, runner: &fakeRunner{}, started: time.Now()}
	if err := a.loop(ctx); err != nil {
		t.Fatalf("paused loop should return nil, got %v", err)
	}
	if got, _ := st.GetTask(ctx, task.ID); got.State != domain.TaskPaused {
		t.Fatalf("loop must leave paused state, got %s", got.State)
	}
	// Resume runs it to completion (fake provider returns no action → done).
	if err := e.ResumeTask(ctx, task.ID, nil); err != nil {
		t.Fatalf("ResumeTask: %v", err)
	}
	if got, _ := st.GetTask(ctx, task.ID); got.State != domain.TaskDone {
		t.Fatalf("after resume state = %s, want done", got.State)
	}
	// Resuming a non-paused task is refused.
	if err := e.ResumeTask(ctx, task.ID, nil); err == nil {
		t.Fatal("resuming a done task should error")
	}
}

// TestFindingEffectSatisfiesProof: a stated effect predicate is accepted as proof
// for a high/critical finding and is persisted with its verify command.
func TestFindingEffectSatisfiesProof(t *testing.T) {
	st := mustStore(t)
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g"})
	a := &agent{eng: &Engine{Store: st}, task: task}

	msg, _ := a.doRecordFinding(ctx, mustJSONRaw(map[string]any{
		"title": "RCE", "severity": "critical", "summary": "cmd exec",
		"effect": "file /tmp/pwn exists on target", "verify_cmd": "stat -c%s /tmp/pwn"}))
	if !strings.Contains(msg, "finding recorded") {
		t.Fatalf("effect should satisfy the proof gate, got %q", msg)
	}
	fs, _ := st.ListFindings(ctx, co.ID)
	if len(fs) != 1 || fs[0].Effect == "" || fs[0].VerifyCmd == "" {
		t.Fatalf("effect/verify_cmd not persisted: %+v", fs)
	}
}
