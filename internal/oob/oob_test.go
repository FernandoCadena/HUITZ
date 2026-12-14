package oob

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/evidence"
	"github.com/fernandocadena/huitz/internal/store"
)

func newServer(t *testing.T) (*Server, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "oob.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	led, err := evidence.New(st, filepath.Join(dir, "ev"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "acme")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g", State: domain.TaskRunning})
	return New(st, led, "http://scanner.example:8800"), st, task.ID
}

func TestRegisterAndCallback(t *testing.T) {
	s, st, taskID := newServer(t)
	ctx := context.Background()

	tok, url, err := s.Register(ctx, taskID, "", "blind SSRF via Location header on /fetch")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(url, "http://scanner.example:8800/"+tok.Token) {
		t.Fatalf("callback url = %q", url)
	}

	// Simulate the target calling back out of band.
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/" + tok.Token + "/path?x=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("callback status = %d", resp.StatusCode)
	}

	ins, err := st.ListOOBInteractions(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(ins) != 1 {
		t.Fatalf("interactions = %d, want 1", len(ins))
	}
	got := ins[0]
	if got.Reason != "blind SSRF via Location header on /fetch" {
		t.Fatalf("reason not correlated: %q", got.Reason)
	}
	if got.Method != "GET" || !strings.Contains(got.Path, "x=1") {
		t.Fatalf("interaction = %+v", got)
	}
	if got.EvidenceID == "" {
		t.Fatal("interaction not bound to evidence ledger")
	}
	// The raw request must be preserved and the ledger must verify.
	rep, err := s.led.Verify(ctx, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK || rep.Records != 1 {
		t.Fatalf("ledger verify: ok=%v records=%d", rep.OK, rep.Records)
	}
}

func TestUnknownTokenIs404(t *testing.T) {
	s, st, taskID := newServer(t)
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()

	// A well-formed but unregistered token.
	resp, _ := http.Get(srv.URL + "/00112233445566778899")
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("unknown token status = %d, want 404", resp.StatusCode)
	}
	// A malformed path never touches the store.
	resp2, _ := http.Get(srv.URL + "/not-a-token")
	resp2.Body.Close()
	if resp2.StatusCode != 404 {
		t.Fatalf("malformed path status = %d, want 404", resp2.StatusCode)
	}
	if n, _ := st.CountOOBInteractions(context.Background(), taskID); n != 0 {
		t.Fatalf("recorded %d interactions for junk requests, want 0", n)
	}
}

func TestValidToken(t *testing.T) {
	if validToken("short") || validToken("ZZ112233445566778899") || validToken("") {
		t.Fatal("validToken accepted a bad token")
	}
	if !validToken("00112233445566778899") {
		t.Fatal("validToken rejected a well-formed token")
	}
}

func TestRegisterWithoutLedger(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "n.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	co, _ := st.CreateCompany(ctx, "x")
	task, _ := st.CreateTask(ctx, domain.Task{CompanyID: co.ID, Goal: "g", State: domain.TaskRunning})
	s := New(st, nil, "http://h:1")
	tok, _, err := s.Register(ctx, task.ID, co.ID, "test")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	defer srv.Close()
	resp, _ := http.Get(srv.URL + "/" + tok.Token)
	resp.Body.Close()
	// Interaction still recorded even without a ledger (no evidence binding).
	ins, _ := st.ListOOBInteractions(ctx, task.ID)
	if len(ins) != 1 || ins[0].EvidenceID != "" {
		t.Fatalf("interactions = %+v", ins)
	}
}
