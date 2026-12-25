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
