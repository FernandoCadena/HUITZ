package sandbox

import (
	"context"
	"testing"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/scope"
)

func TestExtractTargets(t *testing.T) {
	got := ExtractTargets([]string{"nmap", "-sT", "-p", "80,443", "scanme.example.com"})
	if len(got) != 1 || got[0] != "scanme.example.com" {
		t.Fatalf("got %v", got)
	}
	got = ExtractTargets([]string{"httpx", "-u", "https://api.example.com:8443/login?x=1"})
	if len(got) != 1 || got[0] != "api.example.com" {
		t.Fatalf("url host extraction got %v", got)
	}
}

func TestExecDisabledRefuses(t *testing.T) {
	r := &LocalRunner{AllowExec: false}
	res, err := r.Run(context.Background(), Request{TaskID: "t", Argv: []string{"echo", "hi"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Refused == "" || res.Command.ExitCode != -1 {
		t.Fatalf("exec-disabled should refuse, got %+v", res)
	}
}

func TestScopePrecheckRefusesOutOfScope(t *testing.T) {
	pol, _ := scope.Compile([]domain.ScopeRule{{ID: "1", Kind: "domain", Value: "example.com"}}, nil)
	r := &LocalRunner{AllowExec: true, Policy: pol}
	res, _ := r.Run(context.Background(), Request{TaskID: "t", Argv: []string{"nmap", "evil.test"}})
	if res.Refused == "" {
		t.Fatal("out-of-scope target should be refused before exec")
	}
}

func TestLocalExecRuns(t *testing.T) {
	pol, _ := scope.Compile([]domain.ScopeRule{{ID: "1", Kind: "domain", Value: "example.com"}}, nil)
	r := &LocalRunner{AllowExec: true, Policy: pol}
	// echo has no target token, so the scope pre-check passes.
	res, err := r.Run(context.Background(), Request{TaskID: "t", Argv: []string{"echo", "huitz"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Refused != "" {
		t.Fatalf("echo should run, refused: %s", res.Refused)
	}
	if res.Command.ExitCode != 0 || res.Command.Stdout == "" {
		t.Fatalf("unexpected result: %+v", res.Command)
	}
}
