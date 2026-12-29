package store

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/fernandocadena/huitz/internal/domain"
)

func TestMarkSASTValidated(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "sast.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g"})

	// a SAST finding for a sink
	sast := domain.Finding{CompanyID: co.ID, TaskID: task.ID, Kind: domain.FindingSAST,
		Title: "SQLi in login.php:42", Severity: domain.SevHigh, State: domain.FindingProposed,
		Fingerprint: "sast:sqli-param:src/login.php:42"}
	if _, err := st.UpsertFinding(ctx, sast); err != nil {
		t.Fatal(err)
	}
	// validate it dynamically
	n, err := st.MarkSASTValidated(ctx, co.ID, "src/login.php:42", "dastF1")
	if err != nil || n != 1 {
		t.Fatalf("expected 1 confirmed, got %d (%v)", n, err)
	}
	got, _ := st.GetFindingByFingerprintExport(ctx, co.ID, "sast:sqli-param:src/login.php:42")
	if got.State != domain.FindingConfirmed || got.Validates != "dast:dastF1" {
		t.Fatalf("SAST not linked/confirmed: state=%s validates=%s", got.State, got.Validates)
	}
	// a non-matching sink confirms nothing
	if n, _ := st.MarkSASTValidated(ctx, co.ID, "other.php:9", "dastF2"); n != 0 {
		t.Fatalf("non-matching sink should confirm 0, got %d", n)
	}
}
