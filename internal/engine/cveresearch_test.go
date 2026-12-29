package engine

import (
	"context"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/fernandocadena/huitz/internal/config"
	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/store"
	"github.com/fernandocadena/huitz/internal/websearch"
)

type countingSearcher struct {
	mu      sync.Mutex
	queries []string
	calls   int32
}

func (f *countingSearcher) Name() string { return "counting" }
func (f *countingSearcher) Search(ctx context.Context, q string, max int) ([]websearch.Result, error) {
	atomic.AddInt32(&f.calls, 1)
	f.mu.Lock()
	f.queries = append(f.queries, q)
	f.mu.Unlock()
	return []websearch.Result{{Title: "CVE-2021-1", URL: "https://ex/" + q}}, nil
}

func TestDetectVersionPairs(t *testing.T) {
	out := `Apache httpd 2.4.49 (Unix)
Server: nginx 1.18.0
PHP/7.4.3 ready
the 1.0 noise`
	seen := map[string]bool{}
	for _, p := range detectVersionPairs("nmap", out) {
		seen[p.product+" "+p.mm] = true
	}
	if !seen["httpd 2.4"] || !seen["nginx 1.18"] || !seen["php 7.4"] {
		t.Fatalf("expected httpd/nginx/php pairs, got %v", seen)
	}
	if seen["the 1.0"] {
		t.Fatal("noise word 'the' should be dropped")
	}
	if p := detectVersionPairs("cat", out); p != nil {
		t.Fatalf("only recon tools parse versions, got %+v", p)
	}
}

func TestResearchVersionsParallelAndDedup(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "cve.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fs := &countingSearcher{}
	e := &Engine{Store: st, Cfg: config.Config{AutoCVEResearch: true, MaxParallelWorkers: 4}, Search: fs}
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g", Phase: domain.PhaseRecon})

	if n := e.researchVersions(ctx, task, nil, []pv{{"nginx", "1.18"}, {"httpd", "2.4"}, {"php", "7.4"}}); n == 0 {
		t.Fatal("expected intel recorded")
	}
	if got := atomic.LoadInt32(&fs.calls); got != 3 {
		t.Fatalf("expected 3 searches, got %d", got)
	}
	// overlapping pair is deduped; only the new one researches
	_ = e.researchVersions(ctx, task, nil, []pv{{"nginx", "1.18"}, {"openssl", "1.1"}})
	if got := atomic.LoadInt32(&fs.calls); got != 4 {
		t.Fatalf("dedup failed: expected 4 total, got %d", got)
	}
}
