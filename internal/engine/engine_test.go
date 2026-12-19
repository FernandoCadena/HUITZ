package engine

import (
	"context"
	"encoding/json"
	"net/netip"
	"path/filepath"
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
	eng.ingestCommand(ctx, co.ID, task.ID, policy, "nmap", domain.Command{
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
