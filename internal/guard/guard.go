// Package guard holds the brakes on autonomous tool execution that are not
// about network scope (that is package scope). It decides, for a proposed
// command, whether the engine may run it outright, must stop for operator
// approval, or must refuse it entirely — and it enforces per-task budgets.
//
// The model is deny-by-default on destructive classes and allow-by-prefix on
// known-safe argv. Anything neither clearly safe nor clearly forbidden routes
// to a human. That is the whole point of an autonomous offensive tool that is
// safe to run: it never escalates past the operator on its own.
package guard

import (
	"fmt"
	"strings"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
)

// Verdict is what guard decides for a proposed command.
type Verdict int

const (
	// Allow: run it; it matched a safe-prefix rule.
	Allow Verdict = iota
	// NeedApproval: pause the task and ask the operator.
	NeedApproval
	// Deny: refuse; it is a forbidden class and no approval can enable it.
	Deny
)

func (v Verdict) String() string {
	switch v {
	case Allow:
		return "allow"
	case NeedApproval:
		return "need_approval"
	case Deny:
		return "deny"
	default:
		return "unknown"
	}
}

// Decision carries a Verdict and a human-readable reason.
type Decision struct {
	Verdict Verdict
	Reason  string
}

// Rules configures the guard. Zero value is usable (everything routes to
// approval, nothing is pre-allowed) which is the safe default.
type Rules struct {
	// AllowPrefixes are argv prefixes the operator has blessed as safe to run
	// autonomously, e.g. [][]string{{"nmap","-sT"},{"httpx"}}. A command is
	// auto-allowed only if its argv starts with one of these exactly.
	AllowPrefixes [][]string
	// DenyExecutables are program names that are forbidden outright regardless
	// of arguments (destructive / out-of-charter tooling).
	DenyExecutables []string
	// DenySubstrings are argv tokens that force a Deny wherever they appear
	// (e.g. fork-bomb shapes, mass-scan flags). Matched case-insensitively.
	DenySubstrings []string
}

// DefaultDenyExecutables blocks classes HUITZ will not run autonomously: local
// destruction, host/credential tampering, and mass/DoS tooling. This is not a
// complete sandbox (the sandbox package enforces isolation) — it is a clear,
// auditable charter boundary.
var DefaultDenyExecutables = []string{
	"rm", "mkfs", "dd", "shred", "fdisk", "wipefs",
	"shutdown", "reboot", "halt", "poweroff",
	"iptables", "nft", "tc", // host network tampering
	"useradd", "userdel", "passwd", "visudo",
	"slowhttptest", "hping3", "t50", "mhddos", // DoS tooling
}

// DefaultDenySubstrings blocks argv shapes associated with denial-of-service
// or mass targeting even when the executable itself is otherwise allowed.
var DefaultDenySubstrings = []string{
	":(){", "fork", // fork bomb shapes
	"--flood", "flood",
	"0.0.0.0/0", "/0", // internet-wide ranges
}

// NewDefaultRules returns the recommended starting rules: no auto-allow (every
// command needs approval until the operator adds prefixes) and the default
// deny lists active.
func NewDefaultRules() Rules {
	return Rules{
		DenyExecutables: append([]string{}, DefaultDenyExecutables...),
		DenySubstrings:  append([]string{}, DefaultDenySubstrings...),
	}
}

// Evaluate decides a proposed argv. Order: Deny classes first (never
// overridable), then safe-prefix Allow, else NeedApproval.
func (r Rules) Evaluate(argv []string) Decision {
	if len(argv) == 0 {
		return Decision{Deny, "empty command"}
	}
	exe := baseName(argv[0])

	for _, d := range r.DenyExecutables {
		if strings.EqualFold(exe, d) {
			return Decision{Deny, fmt.Sprintf("executable %q is on the deny list (out of charter)", exe)}
		}
	}
	joined := strings.ToLower(strings.Join(argv, " "))
	for _, sub := range r.DenySubstrings {
		if sub == "" {
			continue
		}
		if strings.Contains(joined, strings.ToLower(sub)) {
			return Decision{Deny, fmt.Sprintf("argv contains forbidden token %q (DoS / mass-targeting shape)", sub)}
		}
	}
	for _, pfx := range r.AllowPrefixes {
		if hasArgvPrefix(argv, pfx) {
			return Decision{Allow, "matched safe-prefix " + strings.Join(pfx, " ")}
		}
	}
	return Decision{NeedApproval, "no safe-prefix matched; operator approval required"}
}

func baseName(p string) string {
	if i := strings.LastIndexAny(p, "/\\"); i >= 0 {
		return p[i+1:]
	}
	return p
}

func hasArgvPrefix(argv, pfx []string) bool {
	if len(pfx) == 0 || len(pfx) > len(argv) {
		return false
	}
	// Compare the executable by base name, the rest exactly.
	if !strings.EqualFold(baseName(argv[0]), baseName(pfx[0])) {
		return false
	}
	for i := 1; i < len(pfx); i++ {
		if argv[i] != pfx[i] {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------------------
// Budget enforcement
// ---------------------------------------------------------------------------

// BudgetStatus reports whether a task may continue under its budget.
type BudgetStatus struct {
	OK     bool
	Reason string
}

// CheckBudget compares spend against the limit. A zero field in limit means
// "no limit for this dimension".
func CheckBudget(limit, spent domain.Budget, elapsed time.Duration) BudgetStatus {
	if limit.Turns > 0 && spent.Turns >= limit.Turns {
		return BudgetStatus{Reason: fmt.Sprintf("turn budget exhausted (%d/%d)", spent.Turns, limit.Turns)}
	}
	if limit.Tokens > 0 && spent.Tokens >= limit.Tokens {
		return BudgetStatus{Reason: fmt.Sprintf("token budget exhausted (%d/%d)", spent.Tokens, limit.Tokens)}
	}
	if limit.ToolCalls > 0 && spent.ToolCalls >= limit.ToolCalls {
		return BudgetStatus{Reason: fmt.Sprintf("tool-call budget exhausted (%d/%d)", spent.ToolCalls, limit.ToolCalls)}
	}
	if limit.WallClock > 0 && elapsed >= limit.WallClock {
		return BudgetStatus{Reason: fmt.Sprintf("wall-clock budget exhausted (%s/%s)", elapsed.Round(time.Second), limit.WallClock)}
	}
	return BudgetStatus{OK: true}
}
