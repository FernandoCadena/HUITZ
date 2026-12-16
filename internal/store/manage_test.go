package store

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/fernandocadena/huitz/internal/domain"
)

func TestDeleteTaskCascade(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g", State: domain.TaskDone})
	c, _ := st.RecordCommand(ctx, domain.Command{TaskID: task.ID, Argv: []string{"nmap"}, ExitCode: 0})
	st.UpsertFinding(ctx, domain.Finding{CompanyID: co.ID, TaskID: task.ID, Title: "f", Severity: domain.SevLow, Fingerprint: "fp", CommandIDs: []string{c.ID}})
	st.AddCoverage(ctx, domain.CoverageItem{TaskID: task.ID, Label: "x", Status: domain.CoveragePending})
	st.RegisterOOBToken(ctx, domain.OOBToken{Token: "aa112233445566778899", TaskID: task.ID, CompanyID: co.ID})

	if err := st.DeleteTask(ctx, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetTask(ctx, task.ID); err == nil {
		t.Fatal("task still present")
	}
	if cmds, _ := st.ListCommands(ctx, task.ID); len(cmds) != 0 {
		t.Fatalf("commands not cascaded: %d", len(cmds))
	}
	if fs, _ := st.ListFindings(ctx, co.ID); len(fs) != 0 {
		t.Fatalf("findings not cascaded: %d", len(fs))
	}
	if cov, _ := st.ListCoverage(ctx, task.ID); len(cov) != 0 {
		t.Fatalf("coverage not cascaded: %d", len(cov))
	}
	// Company itself remains.
	if _, err := st.GetCompany(ctx, co.ID); err != nil {
		t.Fatal("company should remain after task delete")
	}
}

func TestDeleteCompanyCascade(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	st.AddScopeRule(ctx, co.ID, "domain", "x.com", "")
	st.UpsertAsset(ctx, domain.Asset{CompanyID: co.ID, Kind: domain.AssetEndpoint, Value: "https://x.com"})
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g", State: domain.TaskDone})
	st.RecordCommand(ctx, domain.Command{TaskID: task.ID, Argv: []string{"nmap"}})
	st.UpsertFinding(ctx, domain.Finding{CompanyID: co.ID, TaskID: task.ID, Title: "f", Severity: domain.SevLow, Fingerprint: "fp"})

	if err := st.DeleteCompany(ctx, co.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetCompany(ctx, co.ID); err == nil {
		t.Fatal("company still present")
	}
	if ts, _ := st.ListTasks(ctx, co.ID); len(ts) != 0 {
		t.Fatalf("tasks not cascaded: %d", len(ts))
	}
	if sc, _ := st.ListScopeRules(ctx, co.ID); len(sc) != 0 {
		t.Fatalf("scope not cascaded: %d", len(sc))
	}
	if as, _ := st.ListAssets(ctx, co.ID); len(as) != 0 {
		t.Fatalf("assets not cascaded: %d", len(as))
	}
	if fs, _ := st.ListFindings(ctx, co.ID); len(fs) != 0 {
		t.Fatalf("findings not cascaded: %d", len(fs))
	}
}
