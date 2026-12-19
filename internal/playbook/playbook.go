// Package playbook turns a methodology phase + the known in-scope targets into a
// concrete, ordered list of tool invocations. It encodes the "what tool, what
// flags" decisions that a weak LLM gets wrong, so the engine can execute a phase
// deterministically and leave the model to reason about the results. Every argv
// it emits is still vetted by the guard and scope gates before it runs.
package playbook

import (
	"strings"

	"github.com/fernandocadena/huitz/internal/domain"
)

// Targets is what the engine knows about the engagement when planning a phase.
type Targets struct {
	Domains  []string // registrable domains in scope (no wildcard prefix)
	Hosts    []string // hostnames / IPs to scan
	WebURLs  []string // scheme://host[:port] endpoints to probe
	Wordlist string   // a content-discovery wordlist that exists on the host, or ""
}

// Step is one planned invocation with a human rationale.
type Step struct {
	Argv      []string
	Rationale string
}

// Plan returns the ordered steps for a phase. privileged enables raw-socket nmap
// flags; otherwise an unprivileged connect scan is used. The caller filters to
// installed tools and applies scope — Plan only decides intent and syntax.
func Plan(phase domain.Phase, t Targets, privileged bool) []Step {
	switch phase {
	case domain.PhaseRecon:
		return reconSteps(t, privileged)
	case domain.PhaseVuln:
		return vulnSteps(t)
	default:
		// Exploitation, lateral movement and privilege escalation are
		// context-specific and intrusive: the agent drives them by hand rather
		// than from a fixed recipe.
		return nil
	}
}

func reconSteps(t Targets, privileged bool) []Step {
	var s []Step
	for _, d := range t.Domains {
		s = append(s,
			Step{[]string{"subfinder", "-d", d, "-silent"}, "enumerate subdomains of " + d},
			Step{[]string{"host", d}, "resolve " + d + " to its IP (enters scope)"},
		)
	}
	// Port + web fingerprint on each concrete host.
	for _, h := range t.Hosts {
		if privileged {
			s = append(s, Step{[]string{"nmap", "-sV", "-Pn", "-n", "-F", h}, "service/version scan of " + h})
		} else {
			s = append(s, Step{[]string{"nmap", "-sT", "-Pn", "-n", "-F", h}, "TCP connect port scan of " + h})
		}
	}
	for _, u := range t.WebURLs {
		s = append(s,
			Step{[]string{"whatweb", u}, "fingerprint web tech at " + u},
			Step{[]string{"curl", "-skI", "--max-time", "10", u}, "read response headers of " + u},
		)
	}
	return s
}

func vulnSteps(t Targets) []Step {
	var s []Step
	for _, u := range t.WebURLs {
		s = append(s,
			Step{[]string{"nuclei", "-u", u, "-jsonl", "-severity", "low,medium,high,critical"}, "template-based vuln scan of " + u},
			Step{[]string{"nikto", "-host", u}, "web server misconfig scan of " + u},
		)
		if t.Wordlist != "" {
			s = append(s, Step{[]string{"ffuf", "-u", strings.TrimRight(u, "/") + "/FUZZ", "-w", t.Wordlist, "-mc", "200,204,301,302,307,401,403"}, "content discovery on " + u})
		}
	}
	return s
}
