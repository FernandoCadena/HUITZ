package store

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/fernandocadena/huitz/internal/domain"
)

func TestLootRoundTripAndDedup(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "loot.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g"})

	l := domain.Loot{TaskID: task.ID, CompanyID: co.ID, Kind: domain.LootCredential, Value: "admin:pw", Source: "/etc/x"}
	if _, err := st.AddLoot(ctx, l); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddLoot(ctx, l); err != nil { // duplicate -> no-op
		t.Fatal(err)
	}
	got, err := st.ListLoot(ctx, task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 loot after dedup, got %d", len(got))
	}
	if got[0].Kind != domain.LootCredential || got[0].Value != "admin:pw" {
		t.Fatalf("round-trip mismatch: %+v", got[0])
	}
	if byco, _ := st.ListLootByCompany(ctx, co.ID); len(byco) != 1 {
		t.Fatalf("expected 1 loot by company, got %d", len(byco))
	}
}
