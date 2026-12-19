package store

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/fernandocadena/huitz/internal/domain"
)

func TestConclusionsAndTransitions(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g"})

	if _, err := st.AddConclusion(ctx, domain.Conclusion{TaskID: task.ID, CompanyID: co.ID, Phase: domain.PhaseRecon, Statement: "port 443 open", Confidence: "confirmed", Basis: "nmap"}); err != nil {
		t.Fatal(err)
	}
	cs, _ := st.ListConclusions(ctx, task.ID)
	if len(cs) != 1 || cs[0].Statement != "port 443 open" || cs[0].Phase != domain.PhaseRecon {
		t.Fatalf("conclusion round-trip failed: %+v", cs)
	}
	if cc, _ := st.ListConclusionsForCompany(ctx, co.ID); len(cc) != 1 {
		t.Fatalf("company conclusions = %d, want 1", len(cc))
	}

	if _, err := st.AddPhaseTransition(ctx, domain.PhaseTransition{TaskID: task.ID, From: domain.PhaseRecon, To: domain.PhaseVuln, Rationale: "surface mapped", Plan: "scan for CVEs"}); err != nil {
		t.Fatal(err)
	}
	ts, _ := st.ListPhaseTransitions(ctx, task.ID)
	if len(ts) != 1 || ts[0].To != domain.PhaseVuln || ts[0].Plan != "scan for CVEs" {
		t.Fatalf("transition round-trip failed: %+v", ts)
	}

	// Phase setter.
	if err := st.SetTaskPhase(ctx, task.ID, domain.PhaseExploit); err != nil {
		t.Fatal(err)
	}
	got, _ := st.GetTask(ctx, task.ID)
	if got.Phase != domain.PhaseExploit {
		t.Fatalf("task phase = %q, want exploitation", got.Phase)
	}
}
