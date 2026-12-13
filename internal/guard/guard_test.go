package guard

import (
	"testing"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
)

func TestDenyBeatsEverything(t *testing.T) {
	r := NewDefaultRules()
	// Even if an operator blessed "rm" as a prefix, the deny list wins.
	r.AllowPrefixes = [][]string{{"rm", "-rf"}}
	d := r.Evaluate([]string{"rm", "-rf", "/"})
	if d.Verdict != Deny {
		t.Fatalf("rm -rf should Deny, got %v (%s)", d.Verdict, d.Reason)
	}
}

func TestDenySubstringDoS(t *testing.T) {
	r := NewDefaultRules()
	// A scan of an internet-wide range must be denied as mass-targeting.
	d := r.Evaluate([]string{"nmap", "-sT", "0.0.0.0/0"})
	if d.Verdict != Deny {
		t.Fatalf("internet-wide range should Deny, got %v", d.Verdict)
	}
}

func TestSafePrefixAllows(t *testing.T) {
	r := NewDefaultRules()
	r.AllowPrefixes = [][]string{{"nmap", "-sT"}}
	d := r.Evaluate([]string{"/usr/bin/nmap", "-sT", "-p", "80,443", "example.com"})
	if d.Verdict != Allow {
		t.Fatalf("blessed prefix should Allow, got %v (%s)", d.Verdict, d.Reason)
	}
}

func TestUnknownNeedsApproval(t *testing.T) {
	r := NewDefaultRules()
	d := r.Evaluate([]string{"sqlmap", "-u", "https://example.com/?id=1"})
	if d.Verdict != NeedApproval {
		t.Fatalf("unblessed offensive tool should route to approval, got %v (%s)", d.Verdict, d.Reason)
	}
}

func TestPrefixMustMatchArgsExactly(t *testing.T) {
	r := NewDefaultRules()
	r.AllowPrefixes = [][]string{{"nmap", "-sT"}}
	// -sS (SYN scan) is not the blessed -sT, so it must not auto-allow.
	d := r.Evaluate([]string{"nmap", "-sS", "example.com"})
	if d.Verdict == Allow {
		t.Fatalf("different flag must not match blessed prefix")
	}
}

func TestBudget(t *testing.T) {
	limit := domain.Budget{Turns: 10, Tokens: 1000, ToolCalls: 5, WallClock: time.Minute}
	if s := CheckBudget(limit, domain.Budget{Turns: 3}, time.Second); !s.OK {
		t.Fatalf("within budget should be OK: %s", s.Reason)
	}
	if s := CheckBudget(limit, domain.Budget{ToolCalls: 5}, time.Second); s.OK {
		t.Fatal("exhausted tool-call budget should stop")
	}
	if s := CheckBudget(limit, domain.Budget{}, 2*time.Minute); s.OK {
		t.Fatal("exceeded wall clock should stop")
	}
}
