package sandbox

import (
	"context"
	"strings"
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

	// Filenames and extension lists must NOT be mistaken for hosts, so an
	// in-scope command that references a wordlist/output file is not refused.
	got = ExtractTargets([]string{"gobuster", "-u", "http://testfire.net", "-w", "common.txt", "-x", "php,html,bak,zip", "-o", "out.json"})
	if len(got) != 1 || got[0] != "testfire.net" {
		t.Fatalf("filename false-positive: got %v, want only testfire.net", got)
	}
	// A real multi-label domain is still extracted.
	got = ExtractTargets([]string{"nikto", "-h", "shop.testfire.net"})
	if len(got) != 1 || got[0] != "shop.testfire.net" {
		t.Fatalf("host got %v", got)
	}
	// Bare IP and CIDR still match.
	got = ExtractTargets([]string{"masscan", "-p1-1000", "203.0.113.5"})
	if len(got) != 1 || got[0] != "203.0.113.5" {
		t.Fatalf("ip got %v", got)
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
	r := &LocalRunner{AllowExec: true, Policy: pol, ScopePrecheck: true}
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

func TestExtractTargetsCommaSeparatedURLs(t *testing.T) {
	argv := []string{"httpx", "-l", "http://186.241.79.147:80,http://186.241.79.147:443,http://186.241.79.147:8080", "-title", "-server"}
	got := ExtractTargets(argv)
	// All three URLs collapse to the single bare IP — and NO bogus token.
	if len(got) != 1 || got[0] != "186.241.79.147" {
		t.Fatalf("ExtractTargets = %v, want [186.241.79.147]", got)
	}
	// Space-separated multi-host also splits.
	g2 := ExtractTargets([]string{"nmap", "-sT", "a.example.com b.example.com"})
	if len(g2) != 2 || g2[0] != "a.example.com" || g2[1] != "b.example.com" {
		t.Fatalf("space-split = %v, want two hosts", g2)
	}
}

func TestShellStaticHost(t *testing.T) {
	cases := map[string]string{
		"${sub}.achemex.com": "achemex.com",
		"$sub.achemex.com":   "achemex.com",
		"${a}${b}.ex.com":    "ex.com",
		"achemex.com":        "achemex.com",
		"${host}":            "",
		"api.ex.com${x}":     "",
	}
	for in, want := range cases {
		if got := shellStaticHost(in); got != want {
			t.Errorf("shellStaticHost(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestExtractTargetsShellLoop(t *testing.T) {
	// A session-mode loop templating the host must pre-check against the static
	// suffix, not the literal "${sub}.achemex.com".
	argv := []string{"bash", "-c", "curl", "http://${sub}.achemex.com", "https://${sub}.achemex.com/x"}
	got := ExtractTargets(argv)
	found := false
	for _, h := range got {
		if h == "achemex.com" {
			found = true
		}
		if strings.Contains(h, "$") {
			t.Fatalf("extracted a non-static host %q", h)
		}
	}
	if !found {
		t.Fatalf("expected achemex.com among %v", got)
	}
}

func TestScopePrecheckToggle(t *testing.T) {
	pol, _ := scope.Compile([]domain.ScopeRule{{Kind: "domain", Value: "example.com"}}, nil)
	req := Request{TaskID: "t", Argv: []string{"curl", "https://not-in-scope.test/"}}

	// With the pre-check ON, an out-of-scope host is refused before exec.
	on := &LocalRunner{AllowExec: false, Policy: pol, ScopePrecheck: true}
	if r, _ := on.Run(context.Background(), req); r.Refused == "" || !strings.Contains(r.Refused, "not in scope") {
		t.Fatalf("precheck on should refuse out-of-scope host, got %q", r.Refused)
	}
	// With it OFF, the pre-check is skipped (here exec is disabled, so it stops at
	// the exec gate instead of the scope refusal).
	off := &LocalRunner{AllowExec: false, Policy: pol, ScopePrecheck: false}
	if r, _ := off.Run(context.Background(), req); strings.Contains(r.Refused, "not in scope") {
		t.Fatalf("precheck off should NOT refuse on scope, got %q", r.Refused)
	}
}

func TestExtractTargetsIgnoresHeaderAndFlagValues(t *testing.T) {
	// The real-world bug: curl's -H "User-Agent: ...Chrome/120.0" was parsed as a
	// host ("user-agent"). Flag values must not become scope targets.
	argv := []string{"curl", "-s", "https://crt.sh/?q=%.achemex.com&output=json",
		"-H", "User-Agent: Mozilla/5.0 (Windows NT 10.0; rv:11.0) Chrome/120.0 Safari/537.36",
		"-u", "admin:secret", "-d", "a=b&c=d"}
	got := ExtractTargets(argv)
	for _, h := range got {
		if h == "user-agent" || h == "rv" || h == "admin" || h == "mozilla" || h == "chrome" {
			t.Fatalf("flag/header value leaked as host: %v", got)
		}
	}
	// The real target host is still extracted.
	found := false
	for _, h := range got {
		if h == "crt.sh" {
			found = true
		}
	}
	if !found {
		t.Fatalf("real host crt.sh missing from %v", got)
	}
}

func TestRequestSkipScopeCheck(t *testing.T) {
	pol, _ := scope.Compile([]domain.ScopeRule{{Kind: "domain", Value: "example.com"}}, nil)
	r := &LocalRunner{AllowExec: false, Policy: pol, ScopePrecheck: true}
	// Per-task opt-out on the request skips the pre-check even with it enabled.
	req := Request{TaskID: "t", Argv: []string{"curl", "https://not-in-scope.test/"}, SkipScopeCheck: true}
	if res, _ := r.Run(context.Background(), req); strings.Contains(res.Refused, "not in scope") {
		t.Fatalf("SkipScopeCheck should bypass the scope pre-check, got %q", res.Refused)
	}
}
