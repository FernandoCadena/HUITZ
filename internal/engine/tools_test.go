package engine

import (
	"context"
	"strings"
	"testing"

	"github.com/fernandocadena/huitz/internal/config"
	"github.com/fernandocadena/huitz/internal/domain"
)

func TestDeadEndDedup(t *testing.T) {
	st := mustStore(t)
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g"})
	a := &agent{eng: &Engine{Store: st, Cfg: config.Config{}}, task: task}

	// First call: argv[0] is a URL (target, not program) -> rejected + dead-end recorded.
	msg1, _ := a.doRunTool(ctx, mustJSONRaw(runToolInput{Argv: []string{"https://x.test/"}}))
	if !strings.Contains(msg1, "target, not a program") {
		t.Fatalf("first call should reject with target-not-program, got %q", msg1)
	}
	// Second identical call: short-circuited as a known dead end.
	msg2, _ := a.doRunTool(ctx, mustJSONRaw(runToolInput{Argv: []string{"https://x.test/"}}))
	if !strings.Contains(msg2, "DEAD END") {
		t.Fatalf("repeat should hit the dead-end block, got %q", msg2)
	}
	if des, _ := st.ListDeadEnds(ctx, task.ID); len(des) != 1 || des[0].Hits < 1 {
		t.Fatalf("expected one recorded dead end, got %+v", des)
	}
}

func TestExploitRequiresVersionFact(t *testing.T) {
	st := mustStore(t)
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g"})
	a := &agent{eng: &Engine{Store: st, Cfg: config.Config{}}, task: task}

	// No version/tech fact yet -> exploit tool is gated.
	msg, _ := a.doRunTool(ctx, mustJSONRaw(runToolInput{Argv: []string{"sqlmap", "-u", "https://x.test/?id=1"}}))
	if !strings.Contains(msg, "Before exploiting") {
		t.Fatalf("exploit without a version fact should be gated, got %q", msg)
	}
	// Record a version conclusion -> gate is satisfied (it then proceeds past the
	// check; without tool exec it stops later, but NOT at the version gate).
	st.AddConclusion(ctx, domain.Conclusion{TaskID: task.ID, CompanyID: co.ID, Statement: "nginx 1.18.0", Confidence: "confirmed"})
	msg2, _ := a.doRunTool(ctx, mustJSONRaw(runToolInput{Argv: []string{"sqlmap", "-u", "https://x.test/?id=1"}}))
	if strings.Contains(msg2, "Before exploiting") {
		t.Fatalf("with a version fact the gate should pass, got %q", msg2)
	}
}
