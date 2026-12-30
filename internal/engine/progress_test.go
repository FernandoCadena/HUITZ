package engine

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/store"
)

// Background CVE intel must NOT count as progress, so a vuln phase that only gets
// the automatic research stream still stalls and advances to exploitation.
func TestProgressCheckIgnoresBackgroundIntel(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g", Phase: domain.PhaseVuln})
	e := &Engine{Store: st}
	p := &planner{eng: e, task: task}

	add := func(stmt string) {
		_, _ = st.AddConclusion(ctx, domain.Conclusion{TaskID: task.ID, CompanyID: co.ID, Phase: domain.PhaseVuln, Statement: stmt, Confidence: "tentative"})
	}

	// Each turn only background intel arrives → should stall and then advance.
	var advanceMsg string
	for i := 0; i < stallTurns+2 && advanceMsg == ""; i++ {
		add("Web intel for nginx 1.18: CVE result " + string(rune('a'+i)))
		if msg := p.progressCheck(ctx); msg != "" {
			advanceMsg = msg
		}
	}
	if p.task.Phase != domain.PhaseExploit {
		t.Fatalf("expected advance to exploitation, phase=%s", p.task.Phase)
	}
	if !strings.Contains(strings.ToLower(advanceMsg), "exploit") {
		t.Fatalf("expected an exploitation nudge, got %q", advanceMsg)
	}
}

// A real finding resets the stall counter (genuine progress keeps the phase).
func TestProgressCheckRealFindingResets(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "p2.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g", Phase: domain.PhaseVuln})
	e := &Engine{Store: st}
	p := &planner{eng: e, task: task}

	for i := 0; i < stallTurns-1; i++ {
		p.progressCheck(ctx) // nothing new → stalled grows
	}
	// a real finding lands → resets
	_, _ = st.UpsertFinding(ctx, domain.Finding{CompanyID: co.ID, TaskID: task.ID, Title: "SQLi", Severity: domain.SevHigh, State: domain.FindingProposed, Fingerprint: "f1"})
	p.progressCheck(ctx)
	if p.stalled != 0 {
		t.Fatalf("real finding should reset stall, got %d", p.stalled)
	}
	if p.task.Phase != domain.PhaseVuln {
		t.Fatalf("should stay in vuln after real progress, got %s", p.task.Phase)
	}
}
