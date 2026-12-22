package engine

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fernandocadena/huitz/internal/config"
	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/evidence"
	"github.com/fernandocadena/huitz/internal/guard"
	"github.com/fernandocadena/huitz/internal/llm"
	"github.com/fernandocadena/huitz/internal/oob"
	"github.com/fernandocadena/huitz/internal/sandbox"
	"github.com/fernandocadena/huitz/internal/scope"
	"github.com/fernandocadena/huitz/internal/skills"
	"github.com/fernandocadena/huitz/internal/store"
	"github.com/fernandocadena/huitz/internal/websearch"
)

func retestEngine(t *testing.T, fp llm.Provider) (*Engine, *store.Store, domain.Company, domain.Task) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	_, _ = st.AddScopeRule(ctx, co.ID, "domain", "example.com", "authorized")
	task, _ := st.CreateTask(ctx, domain.Task{
		CompanyID: co.ID, Goal: "g",
		Budget: domain.Budget{Turns: 10, ToolCalls: 10, WallClock: time.Minute},
	})
	eng := &Engine{
		Store:    st,
		Cfg:      config.Config{},
		Skills:   skills.NewRegistry(),
		Guard:    guard.Rules{AllowPrefixes: [][]string{{"nmap", "-sT"}}, DenyExecutables: guard.DefaultDenyExecutables},
		Provider: func(string) (llm.Provider, error) { return fp, nil },
		Runner:   func(*scope.Policy, []string) sandbox.Runner { return &fakeRunner{} },
	}
	return eng, st, co, task
}

// A retest re-runs the finding's allowed command and records a verdict from the
// judge, updating the finding state and keeping its own command receipt.
func TestRetestReproduced(t *testing.T) {
	ctx := context.Background()
	judge := &fakeProvider{responses: []llm.Response{{Text: "REPRODUCED\nport 80 still open"}}}
	eng, st, co, task := retestEngine(t, judge)

	cmd, _ := st.RecordCommand(ctx, domain.Command{TaskID: task.ID, Argv: []string{"nmap", "-sT", "example.com"}, ExitCode: 0, Stdout: "80/tcp open http"})
	f, _ := st.UpsertFinding(ctx, domain.Finding{
		CompanyID: co.ID, TaskID: task.ID, Title: "HTTP exposed", Severity: "info",
		Summary: "port 80", Fingerprint: "fp1", CommandIDs: []string{cmd.ID},
	})

	rt, err := eng.Retest(ctx, f.ID, "tester")
	if err != nil {
		t.Fatalf("Retest: %v", err)
	}
	if rt.Outcome != domain.RetestReproduced {
		t.Fatalf("outcome = %s, want reproduced", rt.Outcome)
	}
	if len(rt.CommandIDs) != 1 {
		t.Fatalf("expected 1 fresh command, got %d", len(rt.CommandIDs))
	}
	got, _ := st.GetFinding(ctx, f.ID)
	if got.State != domain.FindingConfirmed {
		t.Fatalf("finding state = %s, want confirmed", got.State)
	}
	hist, _ := st.ListRetests(ctx, f.ID)
	if len(hist) != 1 {
		t.Fatalf("expected 1 retest in history, got %d", len(hist))
	}
}

// A finding whose proof command needs approval is not silently re-run; the
// retest is inconclusive and the finding keeps its prior state.
func TestRetestSkipsUnapproved(t *testing.T) {
	ctx := context.Background()
	judge := &fakeProvider{responses: []llm.Response{{Text: "REPRODUCED\nx"}}}
	eng, st, co, task := retestEngine(t, judge)

	// sqlmap is not in the allow-prefix list, so the guard needs approval.
	cmd, _ := st.RecordCommand(ctx, domain.Command{TaskID: task.ID, Argv: []string{"sqlmap", "-u", "http://example.com"}, ExitCode: 0, Stdout: "injectable"})
	f, _ := st.UpsertFinding(ctx, domain.Finding{
		CompanyID: co.ID, TaskID: task.ID, Title: "SQLi", Severity: "high",
		Summary: "injectable", Fingerprint: "fp2", CommandIDs: []string{cmd.ID},
	})

	rt, err := eng.Retest(ctx, f.ID, "tester")
	if err != nil {
		t.Fatalf("Retest: %v", err)
	}
	if rt.Outcome != domain.RetestInconclusive {
		t.Fatalf("outcome = %s, want inconclusive", rt.Outcome)
	}
	if len(rt.CommandIDs) != 0 {
		t.Fatalf("expected no fresh commands, got %d", len(rt.CommandIDs))
	}
}

// With no bound commands, a retest is inconclusive and does not touch the
// finding.
func TestRetestNoCommands(t *testing.T) {
	ctx := context.Background()
	eng, st, co, task := retestEngine(t, &fakeProvider{})
	f, _ := st.UpsertFinding(ctx, domain.Finding{
		CompanyID: co.ID, TaskID: task.ID, Title: "manual", Severity: "low",
		Summary: "noted", Fingerprint: "fp3",
	})
	rt, err := eng.Retest(ctx, f.ID, "tester")
	if err != nil {
		t.Fatalf("Retest: %v", err)
	}
	if rt.Outcome != domain.RetestInconclusive {
		t.Fatalf("outcome = %s, want inconclusive", rt.Outcome)
	}
}

// The agent's add_coverage / mark_coverage tools drive the exploration frontier.
func TestCoverageTools(t *testing.T) {
	ctx := context.Background()
	eng, st, _, task := retestEngine(t, &fakeProvider{})
	a := &agent{eng: eng, task: task}

	if _, c := a.doAddCoverage(ctx, mustInput(map[string]string{"label": "login.jsp", "kind": "auth"})); c != ctrlContinue {
		t.Fatal("add_coverage control")
	}
	if _, c := a.doMarkCoverage(ctx, mustInput(map[string]string{"label": "login.jsp", "status": "covered", "note": "MFA"})); c != ctrlContinue {
		t.Fatal("mark_coverage control")
	}
	cov, _ := st.ListCoverage(ctx, task.ID)
	if len(cov) != 1 || cov[0].Status != domain.CoverageCovered || cov[0].Note != "MFA" {
		t.Fatalf("coverage not persisted: %+v", cov)
	}
}

func mustInput(v any) []byte { b, _ := json.Marshal(v); return b }

// Planner-worker mode: the planner dispatches one worker that scans and records
// a finding, then the planner finishes. Exercises the two-level loop.
func TestPlannerWorkerFlow(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "pw.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	_, _ = st.AddScopeRule(ctx, co.ID, "domain", "example.com", "ok")
	task, _ := st.CreateTask(ctx, domain.Task{
		CompanyID: co.ID, Goal: "map web",
		Budget: domain.Budget{Turns: 20, ToolCalls: 20, WallClock: time.Minute},
	})

	// One provider plays both planner and worker; responses are consumed in call
	// order: planner assign -> worker scan -> worker finding -> worker complete
	// -> planner finish.
	fp := &fakeProvider{responses: []llm.Response{
		{ToolCalls: []llm.ToolCall{call("assign_worker", map[string]any{"objective": "scan web ports", "surface_label": "example.com:web"})}},
		{ToolCalls: []llm.ToolCall{call("run_tool", map[string]any{"argv": []string{"nmap", "-sT", "example.com"}, "rationale": "ports"})}},
		{ToolCalls: []llm.ToolCall{call("record_finding", map[string]any{"title": "HTTP open", "severity": "info", "summary": "80 open"})}},
		{ToolCalls: []llm.ToolCall{call("complete", map[string]string{"summary": "port 80 open"})}},
		{ToolCalls: []llm.ToolCall{call("finish", map[string]string{"summary": "done"})}},
	}}

	eng := &Engine{
		Store:    st,
		Cfg:      config.Config{Orchestrator: "planner-worker", WorkerToolCalls: 6},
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
		t.Fatalf("state = %s, want done", got.State)
	}
	finds, _ := st.ListFindings(ctx, co.ID)
	if len(finds) != 1 {
		t.Fatalf("want 1 finding, got %d", len(finds))
	}
	cmds, _ := st.ListCommands(ctx, task.ID)
	if len(cmds) != 1 {
		t.Fatalf("want 1 command, got %d", len(cmds))
	}
}

// Side-question flow: the agent asks the operator (task blocks), the operator
// answers, and the task resumes and completes seeing the answer in context.
func TestSideQuestionFlow(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "q.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	_, _ = st.AddScopeRule(ctx, co.ID, "domain", "example.com", "ok")
	task, _ := st.CreateTask(ctx, domain.Task{
		CompanyID: co.ID, Goal: "ask then finish",
		Budget: domain.Budget{Turns: 20, ToolCalls: 20, WallClock: time.Minute},
	})
	fp := &fakeProvider{responses: []llm.Response{
		{ToolCalls: []llm.ToolCall{call("ask_operator", map[string]string{"question": "Which creds may I use?"})}},
		// after resume:
		{ToolCalls: []llm.ToolCall{call("complete", map[string]string{"summary": "used provided creds"})}},
	}}
	eng := &Engine{
		Store:    st,
		Cfg:      config.Config{},
		Skills:   skills.NewRegistry(),
		Guard:    guard.Rules{DenyExecutables: guard.DefaultDenyExecutables},
		Provider: func(string) (llm.Provider, error) { return fp, nil },
		Runner:   func(*scope.Policy, []string) sandbox.Runner { return &fakeRunner{} },
	}
	if err := eng.Run(ctx, task.ID, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}
	got, _ := st.GetTask(ctx, task.ID)
	if got.State != domain.TaskBlocked {
		t.Fatalf("state = %s, want blocked", got.State)
	}
	qs, _ := st.ListQuestions(ctx, task.ID, true)
	if len(qs) != 1 {
		t.Fatalf("want 1 pending question, got %d", len(qs))
	}
	if err := eng.AnswerQuestion(ctx, qs[0].ID, "use test:test", "op", nil); err != nil {
		t.Fatalf("AnswerQuestion: %v", err)
	}
	got, _ = st.GetTask(ctx, task.ID)
	if got.State != domain.TaskDone {
		t.Fatalf("after answer state = %s, want done", got.State)
	}
}

// Seeding installs default agent profiles once; a worker dispatched under a
// profile picks up its skills when none were given, and the planner finishes.
func TestMultiAgentDispatch(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "ag.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	_, _ = st.AddScopeRule(ctx, co.ID, "domain", "example.com", "ok")
	task, _ := st.CreateTask(ctx, domain.Task{
		CompanyID: co.ID, Goal: "recon",
		Budget: domain.Budget{Turns: 20, ToolCalls: 20, WallClock: time.Minute},
	})
	fp := &fakeProvider{responses: []llm.Response{
		{ToolCalls: []llm.ToolCall{call("assign_worker", map[string]any{"objective": "enumerate", "surface_label": "example.com", "agent": "recon"})}},
		{ToolCalls: []llm.ToolCall{call("complete", map[string]string{"summary": "enumerated"})}},
		{ToolCalls: []llm.ToolCall{call("finish", map[string]string{"summary": "done"})}},
	}}
	eng := &Engine{
		Store:    st,
		Cfg:      config.Config{Orchestrator: "planner-worker", WorkerToolCalls: 4},
		Skills:   skills.NewRegistry(),
		Guard:    guard.Rules{DenyExecutables: guard.DefaultDenyExecutables},
		Provider: func(string) (llm.Provider, error) { return fp, nil },
		Runner:   func(*scope.Policy, []string) sandbox.Runner { return &fakeRunner{} },
	}
	if err := eng.SeedDefaultAgents(ctx); err != nil {
		t.Fatalf("seed: %v", err)
	}
	// Seed is idempotent.
	if err := eng.SeedDefaultAgents(ctx); err != nil {
		t.Fatalf("seed2: %v", err)
	}
	ags, _ := st.ListAgents(ctx)
	if len(ags) != len(defaultAgentProfiles) {
		t.Fatalf("want %d agents, got %d", len(defaultAgentProfiles), len(ags))
	}
	if _, err := st.GetAgentByName(ctx, "recon"); err != nil {
		t.Fatalf("recon profile missing: %v", err)
	}
	if err := eng.Run(ctx, task.ID, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}
	got, _ := st.GetTask(ctx, task.ID)
	if got.State != domain.TaskDone {
		t.Fatalf("state = %s, want done", got.State)
	}
}

// A recorded lesson is recalled into a future task's context by scope relevance,
// and its recall counter bumps.
func TestLessonsRecordAndRecall(t *testing.T) {
	ctx := context.Background()
	eng, st, co, task := retestEngine(t, &fakeProvider{})
	a := &agent{eng: eng, task: task}

	// Agent records two lessons: one generic, one scoped to "wordpress".
	if _, c := a.doRecordLesson(ctx, mustInput(map[string]string{"scope": "generic", "kind": "tip", "text": "enumerate before exploiting"})); c != ctrlContinue {
		t.Fatal("record generic")
	}
	if _, c := a.doRecordLesson(ctx, mustInput(map[string]string{"scope": "wordpress", "kind": "worked", "text": "check xmlrpc.php"})); c != ctrlContinue {
		t.Fatal("record wp")
	}

	// A task whose goal mentions wordpress should recall both.
	wp, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "test the wordpress login"})
	got := eng.relevantLessons(ctx, wp, 8)
	if len(got) != 2 {
		t.Fatalf("wordpress task recalled %d lessons, want 2", len(got))
	}
	// A task unrelated recalls only the generic one.
	other, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "scan an smtp server"})
	got = eng.relevantLessons(ctx, other, 8)
	if len(got) != 1 || got[0].Scope != "generic" {
		t.Fatalf("unrelated task recalled %+v, want only generic", got)
	}
	// Recall bumped uses.
	all, _ := st.ListLessons(ctx, true)
	for _, l := range all {
		if l.Uses == 0 {
			t.Fatalf("lesson %q never counted a use", l.Text)
		}
	}
}

// The oob_url / oob_check tools mint a callback URL for a reason and surface a
// recorded callback back to the agent, with the finding binding it as evidence.
func TestOOBTools(t *testing.T) {
	ctx := context.Background()
	eng, st, co, task := retestEngine(t, &fakeProvider{})

	// Without an OOB server wired, oob_url explains it is disabled.
	a := &agent{eng: eng, task: task}
	if out, _ := a.doOOBURL(ctx, mustInput(map[string]string{"reason": "blind ssrf"})); !strings.Contains(out, "not enabled") {
		t.Fatalf("expected disabled message, got %q", out)
	}

	// Wire an OOB server (store-backed) and the ledger so bindings work.
	dir := t.TempDir()
	led, err := evidence.New(st, filepath.Join(dir, "ev"))
	if err != nil {
		t.Fatal(err)
	}
	eng.Evidence = led
	eng.OOB = oob.New(st, led, "http://scanner.example:8800")

	out, _ := a.doOOBURL(ctx, mustInput(map[string]string{"reason": "blind SSRF on /fetch"}))
	if !strings.Contains(out, "http://scanner.example:8800/") {
		t.Fatalf("oob_url did not return a callback url: %q", out)
	}

	// No callbacks yet.
	if out, _ := a.doOOBCheck(ctx, nil); !strings.Contains(out, "no out-of-band callbacks") {
		t.Fatalf("expected no-callbacks message, got %q", out)
	}

	// Simulate a callback landing.
	srv := httptest.NewServer(eng.OOB.Handler())
	defer srv.Close()
	toks, _ := st.ListOOBInteractions(ctx, task.ID) // none yet
	_ = toks
	// Pull the token we just registered out of the store via a fresh callback.
	// Mint a second URL we control for the test.
	tok2, url2, _ := eng.OOB.Register(ctx, task.ID, co.ID, "blind RCE via ping")
	_ = tok2
	path := strings.TrimPrefix(url2, "http://scanner.example:8800")
	resp, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if out, _ := a.doOOBCheck(ctx, nil); !strings.Contains(out, "callback(s) recorded") || !strings.Contains(out, "blind RCE via ping") {
		t.Fatalf("oob_check did not surface the callback+reason: %q", out)
	}

	// A finding now binds the OOB evidence as a receipt.
	if _, c := a.doRecordFinding(ctx, mustInput(map[string]any{
		"title": "Blind RCE", "severity": "critical", "summary": "callback fired",
	})); c != ctrlContinue {
		t.Fatal("record_finding control")
	}
	fs, _ := st.ListFindings(ctx, co.ID)
	if len(fs) != 1 || len(fs[0].EvidenceIDs) == 0 {
		t.Fatalf("finding not bound to OOB evidence: %+v", fs)
	}
}

// The system prompt advertises the stateful shell session only when exec mode
// is "session", and tells the agent how to background a listener.
func TestSessionPromptGating(t *testing.T) {
	ctx := context.Background()
	eng, _, _, task := retestEngine(t, &fakeProvider{})
	a := &agent{eng: eng, task: task}

	if strings.Contains(a.systemPrompt(ctx), "SHELL SESSION") {
		t.Fatal("session prompt present in default (sandbox) mode")
	}
	eng.Cfg.ExecMode = "session"
	p := a.systemPrompt(ctx)
	if !strings.Contains(p, "SHELL SESSION") || !strings.Contains(p, `"&"`) {
		t.Fatal("session prompt missing when exec mode is session")
	}
}

// A web-saved LLM override takes precedence over the env config, and clearing it
// falls back to env. EffectiveLLM reports the source and never leaks the key.
func TestLLMOverridePrecedence(t *testing.T) {
	ctx := context.Background()
	eng, st, _, _ := retestEngine(t, &fakeProvider{})
	eng.Cfg.LLM = config.LLMProfile{Provider: "anthropic", Model: "env-model", APIKey: "envkey"}

	prov, base, model, keySet, source := eng.EffectiveLLM(ctx)
	if source != "env" || prov != "anthropic" || model != "env-model" || !keySet || base != "" {
		t.Fatalf("env effective wrong: %s/%s/%s key=%v src=%s", prov, base, model, keySet, source)
	}

	if err := st.SetLLMSettings(ctx, domain.LLMSettings{Provider: "openai", BaseURL: "https://nim", Model: "web-model", APIKey: "webkey"}); err != nil {
		t.Fatal(err)
	}
	prov, base, model, keySet, source = eng.EffectiveLLM(ctx)
	if source != "web" || prov != "openai" || base != "https://nim" || model != "web-model" || !keySet {
		t.Fatalf("web override not in effect: %s/%s/%s key=%v src=%s", prov, base, model, keySet, source)
	}
	// An override missing a model is ignored (falls back to env).
	_ = st.SetLLMSettings(ctx, domain.LLMSettings{Provider: "openai", Model: ""})
	if _, _, _, _, src := eng.EffectiveLLM(ctx); src != "env" {
		t.Fatalf("incomplete override should be ignored, src=%s", src)
	}

	_ = st.ClearLLMSettings(ctx)
	if _, _, m, _, src := eng.EffectiveLLM(ctx); src != "env" || m != "env-model" {
		t.Fatalf("clear did not fall back to env: %s src=%s", m, src)
	}
}

// TestLLM reports tool-calling: a model that emits a tool_call passes; one that
// only returns prose connects but is flagged as unable to drive the agent.
func TestLLMToolCallingProbe(t *testing.T) {
	ctx := context.Background()

	// Model that calls the probe tool.
	engOK, _, _, _ := retestEngine(t, &fakeProvider{responses: []llm.Response{
		{ToolCalls: []llm.ToolCall{call("report_ready", map[string]string{"status": "ok"})}, StopReason: "tool_use"},
	}})
	res, err := engOK.TestLLM(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Connected || !res.ToolCalling {
		t.Fatalf("expected connected+toolcalling, got %+v", res)
	}

	// Model that only talks (no tool_calls) — e.g. a model without tool support.
	engProse, _, _, _ := retestEngine(t, &fakeProvider{responses: []llm.Response{
		{Text: "Sure, I am operational.", StopReason: "end"},
	}})
	res2, err := engProse.TestLLM(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !res2.Connected || res2.ToolCalling {
		t.Fatalf("expected connected but NOT toolcalling, got %+v", res2)
	}
	if !strings.Contains(res2.Note, "tool_call") {
		t.Fatalf("note should explain the missing tool_call: %q", res2.Note)
	}
}

// Every tool schema must serialize "required" as a JSON array, never null:
// strict OpenAI-schema validators (LM Studio) reject a null required.
func TestToolSchemasRequiredIsArray(t *testing.T) {
	var specs []llm.ToolSpec
	specs = append(specs, agentTools()...)
	specs = append(specs, buildPlannerToolSpecs()...)
	for _, s := range specs {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(s.Schema, &m); err != nil {
			t.Fatalf("tool %s: bad schema json: %v", s.Name, err)
		}
		req, ok := m["required"]
		if !ok {
			t.Fatalf("tool %s: schema has no 'required' key", s.Name)
		}
		if string(req) == "null" {
			t.Fatalf("tool %s: 'required' is null (must be [])", s.Name)
		}
		var arr []string
		if err := json.Unmarshal(req, &arr); err != nil {
			t.Fatalf("tool %s: 'required' is not an array: %s", s.Name, string(req))
		}
	}
}

// ApproveAllForTask clears a task's whole approval queue in one call: every
// pending approval is executed and the run resumes once the queue is empty.
func TestApproveAllForTask(t *testing.T) {
	ctx := context.Background()
	// On resume the agent simply completes.
	eng, st, co, task := retestEngine(t, &fakeProvider{responses: []llm.Response{
		{ToolCalls: []llm.ToolCall{call("complete", map[string]string{"summary": "done"})}},
	}})
	_ = co
	// Seed two pending approvals and block the task (as the agent would).
	a1, _ := st.CreateApproval(ctx, domain.Approval{TaskID: task.ID, Reason: "needs ok", Argv: []string{"nmap", "-sS", "example.com"}})
	a2, _ := st.CreateApproval(ctx, domain.Approval{TaskID: task.ID, Reason: "needs ok", Argv: []string{"nikto", "-h", "example.com"}})
	_ = st.UpdateTaskState(ctx, task.ID, domain.TaskBlocked, "")

	n, err := eng.ApproveAllForTask(ctx, task.ID, "op", task.Skills)
	if err != nil {
		t.Fatalf("ApproveAllForTask: %v", err)
	}
	if n != 2 {
		t.Fatalf("approved %d, want 2", n)
	}
	// Both approvals are now approved, none pending.
	if p, _ := st.ListApprovals(ctx, task.ID, true); len(p) != 0 {
		t.Fatalf("still %d pending after approve-all", len(p))
	}
	g1, _ := st.GetApproval(ctx, a1.ID)
	g2, _ := st.GetApproval(ctx, a2.ID)
	if g1.State != domain.ApprovalApproved || g2.State != domain.ApprovalApproved {
		t.Fatalf("approvals not approved: %s %s", g1.State, g2.State)
	}
	// The run resumed and completed.
	got, _ := st.GetTask(ctx, task.ID)
	if got.State != domain.TaskDone {
		t.Fatalf("task state = %s, want done", got.State)
	}
}

// ApproveAllPending spans tasks: a pending approval in each of two tasks is
// cleared by one call.
func TestApproveAllPendingAcrossTasks(t *testing.T) {
	ctx := context.Background()
	eng, st, co, taskA := retestEngine(t, &fakeProvider{responses: []llm.Response{
		{ToolCalls: []llm.ToolCall{call("complete", map[string]string{"summary": "a"})}},
		{ToolCalls: []llm.ToolCall{call("complete", map[string]string{"summary": "b"})}},
	}})
	taskB, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "second", State: domain.TaskBlocked,
		Budget: domain.Budget{Turns: 5, ToolCalls: 5, WallClock: time.Minute}})
	st.CreateApproval(ctx, domain.Approval{TaskID: taskA.ID, Reason: "x", Argv: []string{"id"}})
	st.CreateApproval(ctx, domain.Approval{TaskID: taskB.ID, Reason: "x", Argv: []string{"id"}})
	_ = st.UpdateTaskState(ctx, taskA.ID, domain.TaskBlocked, "")

	n, err := eng.ApproveAllPending(ctx, "op")
	if err != nil {
		t.Fatalf("ApproveAllPending: %v", err)
	}
	if n != 2 {
		t.Fatalf("approved %d across tasks, want 2", n)
	}
	if p, _ := st.ListApprovals(ctx, "", true); len(p) != 0 {
		t.Fatalf("still %d pending globally", len(p))
	}
}

// With AutoApprove on, a guard "needs approval" action runs immediately instead
// of blocking the task.
func TestAutoApproveRunsWithoutBlocking(t *testing.T) {
	ctx := context.Background()
	fr := &fakeRunner{}
	// nikto is neither allow-prefixed nor denied -> NeedApproval.
	eng, st, co, task := retestEngine(t, &fakeProvider{responses: []llm.Response{
		{ToolCalls: []llm.ToolCall{call("run_tool", map[string]any{"argv": []string{"nikto", "-h", "example.com"}, "rationale": "scan"})}},
		{ToolCalls: []llm.ToolCall{call("complete", map[string]string{"summary": "done"})}},
	}})
	eng.Runner = func(*scope.Policy, []string) sandbox.Runner { return fr }
	// Turn on auto-approve and reload the task so the agent sees the flag.
	if err := st.SetTaskAutoApprove(ctx, task.ID, true); err != nil {
		t.Fatal(err)
	}
	task, _ = st.GetTask(ctx, task.ID)
	if !task.AutoApprove {
		t.Fatal("auto-approve not persisted")
	}

	if err := eng.Run(ctx, task.ID, nil); err != nil {
		t.Fatalf("Run: %v", err)
	}
	got, _ := st.GetTask(ctx, task.ID)
	if got.State != domain.TaskDone {
		t.Fatalf("state = %s, want done (should not block)", got.State)
	}
	// No approval row should have been created.
	if ap, _ := st.ListApprovals(ctx, task.ID, false); len(ap) != 0 {
		t.Fatalf("auto-approve created %d approval rows, want 0", len(ap))
	}
	// The command actually ran.
	if cmds, _ := st.ListCommands(ctx, task.ID); len(cmds) != 1 {
		t.Fatalf("commands = %d, want 1", len(cmds))
	}
	_ = co
}

type fakeSearcher struct{ results []websearch.Result }

func (f *fakeSearcher) Name() string { return "fake" }
func (f *fakeSearcher) Search(ctx context.Context, q string, max int) ([]websearch.Result, error) {
	return f.results, nil
}

// web_search returns results framed as untrusted; without a provider it explains
// it is not configured.
func TestWebSearchTool(t *testing.T) {
	ctx := context.Background()
	eng, _, _, task := retestEngine(t, &fakeProvider{})
	a := &agent{eng: eng, task: task}

	if out, _ := a.doWebSearch(ctx, mustInput(map[string]any{"query": "log4shell"})); !strings.Contains(out, "not configured") {
		t.Fatalf("expected not-configured message, got %q", out)
	}

	eng.Search = &fakeSearcher{results: []websearch.Result{
		{Title: "Log4Shell", URL: "https://ex/cve", Snippet: "JNDI lookup RCE"},
	}}
	out, _ := a.doWebSearch(ctx, mustInput(map[string]any{"query": "log4shell"}))
	if !strings.Contains(out, "Log4Shell") || !strings.Contains(out, "https://ex/cve") {
		t.Fatalf("results missing: %q", out)
	}
	if !strings.Contains(strings.ToUpper(out), "UNTRUSTED") {
		t.Fatalf("results not framed as untrusted: %q", out)
	}
}

// pathsGuidance warns against shell constructs in sandbox mode and against
// inventing paths.
func TestPathsGuidance(t *testing.T) {
	sb := pathsGuidance("sandbox", false)
	if !strings.Contains(sb, "no shell") || !strings.Contains(sb, "process substitution") {
		t.Fatalf("sandbox guidance missing no-shell rule: %q", sb)
	}
	if !strings.Contains(sb, "/opt/wordlists") {
		t.Fatalf("guidance should warn against invented paths: %q", sb)
	}
	se := pathsGuidance("session", false)
	if !strings.Contains(se, "persistent shell") {
		t.Fatalf("session guidance wrong: %q", se)
	}
}

// run_tool must accept argv as a proper array, as a single command string, and
// as a one-element array holding a whole command line (what broke execution).
func TestArgvNormalization(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{`{"argv":["nmap","-sV","x"]}`, []string{"nmap", "-sV", "x"}},
		{`{"argv":"httpx -c -l https://x"}`, []string{"httpx", "-c", "-l", "https://x"}},
		{`{"argv":["ffuf -w /usr/share/wordlists/common.txt -u https://x/FUZZ"]}`,
			[]string{"ffuf", "-w", "/usr/share/wordlists/common.txt", "-u", "https://x/FUZZ"}},
		{`{"argv":["sh","-c","echo hi"]}`, []string{"sh", "-c", "echo hi"}}, // real 3-element argv untouched
		{`{"argv":"gobuster -w \"/path with space/w.txt\" -u https://x"}`,
			[]string{"gobuster", "-w", "/path with space/w.txt", "-u", "https://x"}},
	}
	for _, c := range cases {
		var in runToolInput
		if err := json.Unmarshal([]byte(c.in), &in); err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if len(in.Argv) != len(c.want) {
			t.Fatalf("%s -> %v, want %v", c.in, in.Argv, c.want)
		}
		for i := range c.want {
			if in.Argv[i] != c.want[i] {
				t.Fatalf("%s -> %v, want %v", c.in, in.Argv, c.want)
			}
		}
	}
}

// evidenceCaptureFilter: default skips 404s, "2xx" keeps only successes, "all"
// keeps everything.
func TestEvidenceCaptureFilter(t *testing.T) {
	def := evidenceCaptureFilter("interesting")
	if def(404) {
		t.Fatal("default should skip 404")
	}
	if !def(200) || !def(500) || !def(403) {
		t.Fatal("default should keep non-404")
	}
	only2xx := evidenceCaptureFilter("2xx")
	if !only2xx(200) || only2xx(404) || only2xx(500) {
		t.Fatal("2xx filter wrong")
	}
	if evidenceCaptureFilter("all") != nil {
		t.Fatal("all should be nil (log everything)")
	}
}

// run_tool rejects argv whose first element is a flag (model dropped the binary).
func TestRunToolRejectsMissingProgram(t *testing.T) {
	ctx := context.Background()
	eng, st, _, task := retestEngine(t, &fakeProvider{})
	a := &agent{eng: eng, task: task}
	out, c := a.doRunTool(ctx, mustInput(map[string]any{"argv": []string{"-vz", "testfire.net", "443"}, "rationale": "x"}))
	if c != ctrlContinue || !strings.Contains(out, "argv[0] must be the program") {
		t.Fatalf("expected program-name error, got %q", out)
	}
	if cmds, _ := st.ListCommands(ctx, task.ID); len(cmds) != 0 {
		t.Fatalf("a malformed command should not run (got %d)", len(cmds))
	}
}

// drainDirectives injects pending operator messages into the agent context and
// marks them consumed (so the operator can redirect a running task).
func TestDirectivesInjected(t *testing.T) {
	ctx := context.Background()
	eng, st, _, task := retestEngine(t, &fakeProvider{})
	a := &agent{eng: eng, task: task}
	st.AddDirective(ctx, domain.Directive{TaskID: task.ID, Text: "focus on the login form", By: "op"})
	st.AddDirective(ctx, domain.Directive{TaskID: task.ID, Text: "creds are admin:admin", By: "op"})

	a.drainDirectives(ctx)
	if len(a.messages) != 1 {
		t.Fatalf("expected 1 injected message, got %d", len(a.messages))
	}
	m := a.messages[0].Content
	if !strings.Contains(m, "OPERATOR DIRECTIVE") || !strings.Contains(m, "login form") || !strings.Contains(m, "admin:admin") {
		t.Fatalf("directive content wrong: %q", m)
	}
	if pend, _ := st.ListDirectives(ctx, task.ID, true); len(pend) != 0 {
		t.Fatalf("directives not marked consumed: %d pending", len(pend))
	}
	// A second drain with nothing pending adds no message.
	a.drainDirectives(ctx)
	if len(a.messages) != 1 {
		t.Fatalf("second drain added a message with nothing pending")
	}
}

// TestPlannerDirectivesInjected guards that steering also reaches the planner in
// planner-worker mode (the recommended orchestrator), not just the single agent.
func TestPlannerDirectivesInjected(t *testing.T) {
	ctx := context.Background()
	eng, st, _, task := retestEngine(t, &fakeProvider{})
	p := &planner{eng: eng, task: task}
	st.AddDirective(ctx, domain.Directive{TaskID: task.ID, Text: "skip port scanning", By: "op"})

	p.drainDirectives(ctx)
	if len(p.messages) != 1 {
		t.Fatalf("expected 1 injected planner message, got %d", len(p.messages))
	}
	if !strings.Contains(p.messages[0].Content, "skip port scanning") {
		t.Fatalf("planner directive content wrong: %q", p.messages[0].Content)
	}
	if pend, _ := st.ListDirectives(ctx, task.ID, true); len(pend) != 0 {
		t.Fatalf("planner directives not marked consumed: %d pending", len(pend))
	}
}

// TestPlannerAutoAdvance guards that the planner-worker loop progresses past
// recon: advance_phase moves the phase, and auto-advance kicks in after too many
// turns without it (so weak planners don't get stuck in the first phase).
func TestPlannerAutoAdvance(t *testing.T) {
	ctx := context.Background()
	eng, st, _, task := retestEngine(t, &fakeProvider{})
	p := &planner{eng: eng, task: task}

	// Explicit advance.
	out := p.advancePhase(ctx, mustJSONRaw(map[string]string{
		"to": "vuln-analysis", "rationale": "surface mapped", "plan": "run nuclei"}))
	if !strings.Contains(out, "Vulnerability") && !strings.Contains(out, "vuln") {
		t.Fatalf("advancePhase reply: %q", out)
	}
	if got, _ := st.GetTaskState(ctx, task.ID); got == "" {
		_ = got
	}
	if p.task.Phase != domain.PhaseVuln {
		t.Fatalf("phase not advanced, got %q", p.task.Phase)
	}

	// Auto-advance after the threshold with no explicit call.
	p.turnsInPhase = autoAdvanceTurns
	if msg := p.maybeAutoAdvance(ctx); msg == "" {
		t.Fatal("expected auto-advance to fire")
	}
	if p.task.Phase == domain.PhaseVuln {
		t.Fatal("auto-advance did not change the phase")
	}
}

// TestRunSASTRecordsSASTFindings guards the pre-pentest SAST pass: scanning the
// task's source tree records kind=sast findings.
func TestRunSASTRecordsSASTFindings(t *testing.T) {
	if _, err := os.Stat("../../tools/sast-audit/sast_audit.py"); err != nil {
		t.Skip("vendored sast tool not present")
	}
	ctx := context.Background()
	eng, st, company, task := retestEngine(t, &fakeProvider{})
	eng.Cfg.SASTDir = "../../tools/sast-audit"

	dir := t.TempDir()
	src := "import os\ndef h(req):\n    os.system('ping ' + req.get('c'))\n"
	if err := os.WriteFile(filepath.Join(dir, "vuln.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	task.SourceDir = dir
	task.Phase = domain.PhaseCodeReview
	a := &agent{eng: eng, task: task}

	out, ctrl := a.doRunSAST(ctx, []byte(`{}`))
	if ctrl != ctrlContinue {
		t.Fatalf("unexpected control %v", ctrl)
	}
	if !strings.Contains(out, "SAST scan complete") {
		t.Fatalf("unexpected run_sast output: %q", out)
	}
	fs, _ := st.ListFindings(ctx, company.ID)
	sastN := 0
	for _, f := range fs {
		if f.Kind == domain.FindingSAST {
			sastN++
		}
	}
	if sastN == 0 {
		t.Fatalf("expected at least one SAST finding, got %d of %d", sastN, len(fs))
	}
}

// TestWorkerInterruptedBySteering guards that a running worker stops at its next
// step when the operator posts a directive, handing control back to the planner
// (without consuming the directive — the planner does that).
func TestWorkerInterruptedBySteering(t *testing.T) {
	ctx := context.Background()
	// The fake provider returns an empty response; if the worker reached it the
	// loop would end without the "Interrupted" report, failing the assertion
	// below — so the directive must short-circuit first.
	fp := &fakeProvider{}
	eng, st, _, task := retestEngine(t, fp)
	st.AddDirective(ctx, domain.Directive{TaskID: task.ID, Text: "switch to the admin panel", By: "op"})
	a := &agent{eng: eng, task: task, provider: fp, providerName: "x",
		objective: "scan ports", started: time.Now()}

	report, err := a.workerLoop(ctx)
	if err != nil {
		t.Fatalf("workerLoop: %v", err)
	}
	if !strings.Contains(report, "Interrupted") {
		t.Fatalf("expected interrupted report, got %q", report)
	}
	// The directive stays pending for the planner to consume.
	if pend, _ := st.ListDirectives(ctx, task.ID, true); len(pend) != 1 {
		t.Fatalf("worker should not consume the directive; pending=%d", len(pend))
	}
}
