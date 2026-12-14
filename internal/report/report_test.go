package report

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/store"
)

// setup builds a small engagement: one company, one scope rule, one asset, one
// task, one command, one high finding bound to that command+asset, and a
// covered + a pending coverage item.
func setup(t *testing.T) (*store.Store, string) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()

	co, err := st.CreateCompany(ctx, "Acme Corp")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddScopeRule(ctx, co.ID, "domain", "acme.example", "primary"); err != nil {
		t.Fatal(err)
	}
	asset, err := st.UpsertAsset(ctx, domain.Asset{CompanyID: co.ID, Kind: domain.AssetEndpoint, Value: "https://acme.example/login"})
	if err != nil {
		t.Fatal(err)
	}
	task, err := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "Test the login flow", State: domain.TaskDone, Skills: []string{"offensive-sqli"}})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := st.RecordCommand(ctx, domain.Command{TaskID: task.ID, Argv: []string{"sqlmap", "-u", "https://acme.example/login"}, ExitCode: 0, Stdout: "parameter is injectable"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertFinding(ctx, domain.Finding{
		CompanyID:   co.ID,
		TaskID:      task.ID,
		Title:       "SQL injection in login",
		Severity:    domain.SevHigh,
		State:       domain.FindingConfirmed,
		Summary:     "The username parameter is injectable.",
		Evidence:    "parameter 'username' is injectable",
		Fingerprint: "sqli-login",
		AssetIDs:    []string{asset.ID},
		CommandIDs:  []string{cmd.ID},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddCoverage(ctx, domain.CoverageItem{TaskID: task.ID, Label: "login form", Kind: "auth", Status: domain.CoverageCovered}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddCoverage(ctx, domain.CoverageItem{TaskID: task.ID, Label: "admin panel", Kind: "auth", Status: domain.CoveragePending}); err != nil {
		t.Fatal(err)
	}
	return st, co.ID
}

func TestBuildModel(t *testing.T) {
	st, companyID := setup(t)
	m, err := New(st, nil).Build(context.Background(), companyID, "test")
	if err != nil {
		t.Fatal(err)
	}
	if m.Company.Name != "Acme Corp" {
		t.Fatalf("company = %q", m.Company.Name)
	}
	if m.Totals() != 1 || m.OpenCount != 1 {
		t.Fatalf("findings total=%d open=%d", m.Totals(), m.OpenCount)
	}
	if m.SeverityCounts[domain.SevHigh] != 1 {
		t.Fatalf("high count = %d", m.SeverityCounts[domain.SevHigh])
	}
	fv := m.Findings[0]
	if len(fv.Commands) != 1 {
		t.Fatalf("finding commands = %d, want 1 (receipt binding)", len(fv.Commands))
	}
	if len(fv.Assets) != 1 {
		t.Fatalf("finding assets = %d, want 1", len(fv.Assets))
	}
	if m.Coverage.Total != 2 || m.Coverage.Covered != 1 || m.Coverage.Pending != 1 {
		t.Fatalf("coverage total=%d covered=%d pending=%d", m.Coverage.Total, m.Coverage.Covered, m.Coverage.Pending)
	}
	if len(m.Coverage.Gaps) != 1 || m.Coverage.Gaps[0].Label != "admin panel" {
		t.Fatalf("gaps = %+v", m.Coverage.Gaps)
	}
}

func TestSeverityOrdering(t *testing.T) {
	st, companyID := setup(t)
	ctx := context.Background()
	co, _ := st.GetCompany(ctx, companyID)
	task, _ := st.ListTasks(ctx, co.ID)
	// Add a critical finding after the high one; it must sort first.
	if _, err := st.UpsertFinding(ctx, domain.Finding{
		CompanyID: co.ID, TaskID: task[0].ID, Title: "RCE", Severity: domain.SevCritical,
		State: domain.FindingConfirmed, Fingerprint: "rce",
	}); err != nil {
		t.Fatal(err)
	}
	m, err := New(st, nil).Build(ctx, companyID, "test")
	if err != nil {
		t.Fatal(err)
	}
	if m.Findings[0].Finding.Severity != domain.SevCritical {
		t.Fatalf("first finding severity = %s, want critical", m.Findings[0].Finding.Severity)
	}
}

func TestMarkdownRender(t *testing.T) {
	st, companyID := setup(t)
	m, _ := New(st, nil).Build(context.Background(), companyID, "test")
	md := m.Markdown()
	for _, want := range []string{"# Acme Corp", "SQL injection in login", "sqlmap", "acme.example", "Cobertura de exploración", "admin panel"} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q", want)
		}
	}
}

func TestHTMLRenderEscapes(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "x.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "Acme")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g", State: domain.TaskDone})
	// A finding whose title carries an XSS payload must be escaped in HTML.
	if _, err := st.UpsertFinding(ctx, domain.Finding{
		CompanyID: co.ID, TaskID: task.ID, Title: "<script>alert(1)</script>",
		Severity: domain.SevLow, State: domain.FindingProposed, Fingerprint: "xss",
	}); err != nil {
		t.Fatal(err)
	}
	m, _ := New(st, nil).Build(ctx, co.ID, "test")
	h := m.HTML()
	if strings.Contains(h, "<script>alert(1)</script>") {
		t.Fatal("HTML report did not escape a finding title (XSS)")
	}
	if !strings.Contains(h, "&lt;script&gt;") {
		t.Fatal("expected escaped payload in HTML")
	}
	if !strings.HasPrefix(h, "<!DOCTYPE html>") {
		t.Fatal("HTML report is not a full document")
	}
}

func TestBuildUnknownCompany(t *testing.T) {
	st, _ := setup(t)
	if _, err := New(st, nil).Build(context.Background(), "does-not-exist", "test"); err == nil {
		t.Fatal("expected error for unknown company")
	}
}
