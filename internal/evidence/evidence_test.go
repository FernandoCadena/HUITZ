package evidence

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/store"
)

func newTestLogger(t *testing.T) (*Logger, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	// A task row is needed (FK).
	ctx := context.Background()
	c, err := st.CreateCompany(ctx, "acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateTask(ctx, domain.Task{ID: "task1", CompanyID: c.ID, Goal: "g"}); err != nil {
		t.Fatal(err)
	}
	l, err := New(st, filepath.Join(dir, "evidence"))
	if err != nil {
		t.Fatalf("new logger: %v", err)
	}
	return l, st, dir
}

func TestLogAndVerifyOK(t *testing.T) {
	l, _, _ := newTestLogger(t)
	ctx := context.Background()

	e1, err := l.Log(ctx, "task1", domain.EvidenceTraffic, []byte("GET / HTTP/1.1\r\n\r\n200 OK"),
		map[string]string{"host": "app.example.com", "status": "200"})
	if err != nil {
		t.Fatalf("log1: %v", err)
	}
	if e1.Seq != 1 || e1.PrevChain != "" {
		t.Fatalf("first record seq/prev wrong: %+v", e1)
	}
	if e1.Signature == "" {
		t.Fatalf("expected signed record")
	}
	e2, err := l.Log(ctx, "task1", domain.EvidenceTraffic, []byte("second flow"), nil)
	if err != nil {
		t.Fatalf("log2: %v", err)
	}
	if e2.Seq != 2 || e2.PrevChain != e1.ChainHash {
		t.Fatalf("chain not linked: %+v", e2)
	}

	rep, err := l.Verify(ctx, "task1")
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !rep.OK || rep.Records != 2 || rep.Signed != 2 {
		t.Fatalf("verify not clean: %+v", rep)
	}
}

func TestVerifyDetectsBlobTamper(t *testing.T) {
	l, _, _ := newTestLogger(t)
	ctx := context.Background()
	e, err := l.Log(ctx, "task1", domain.EvidenceBlob, []byte("original evidence"), nil)
	if err != nil {
		t.Fatal(err)
	}
	// Tamper the stored blob.
	if err := os.WriteFile(l.ContentPath(e), []byte("forged evidence!"), 0o640); err != nil {
		t.Fatal(err)
	}
	rep, _ := l.Verify(ctx, "task1")
	if rep.OK {
		t.Fatalf("expected tamper to be detected, got clean report")
	}
}

func TestVerifyDetectsRowTamper(t *testing.T) {
	l, st, _ := newTestLogger(t)
	ctx := context.Background()
	if _, err := l.Log(ctx, "task1", domain.EvidenceTraffic, []byte("flow"),
		map[string]string{"status": "200"}); err != nil {
		t.Fatal(err)
	}
	// Tamper a row field that feeds the chain hash (meta) directly in the DB.
	if _, err := st.DB().ExecContext(ctx,
		`UPDATE evidence SET meta='{"status":"500"}' WHERE task_id='task1'`); err != nil {
		t.Fatal(err)
	}
	rep, _ := l.Verify(ctx, "task1")
	if rep.OK {
		t.Fatalf("expected row tamper to break the chain hash")
	}
}

func TestVerifyAllEmpty(t *testing.T) {
	l, _, _ := newTestLogger(t)
	rep, err := l.VerifyAll(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK || rep.Records != 0 {
		t.Fatalf("empty ledger should verify clean: %+v", rep)
	}
}
