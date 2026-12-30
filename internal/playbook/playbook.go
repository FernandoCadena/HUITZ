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
	// Tags are fingerprinted technologies/products (nginx, wordpress, apache, php,
	// ...) used to focus nuclei with -tags. CVEs are specific CVE ids found during
	// vuln analysis, used to confirm/exploit with nuclei -id in the exploitation phase.
	Tags []string
	CVEs []string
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
	case domain.PhaseExploit:
		return exploitSteps(t)
	default:
		// Lateral movement and privilege escalation are context-specific and
		// intrusive: the agent drives them by hand rather than from a fixed recipe.
		return nil
	}
}

func reconSteps(t Targets, privileged bool) []Step {
	var s []Step
	// 1) Breadth: enumerate the full namespace of each in-scope domain from many
	// sources (passive first), so no subdomain/host is missed. Optional tools are
	// filtered to what's installed by the caller.
	for _, d := range t.Domains {
		s = append(s,
			Step{[]string{"subfinder", "-d", d, "-silent", "-all"}, "enumerate subdomains of " + d + " (all passive sources)"},
			Step{[]string{"amass", "enum", "-passive", "-d", d, "-timeout", "5"}, "passive subdomain enumeration of " + d},
			Step{[]string{"curl", "-s", "--max-time", "20", "https://crt.sh/?q=" + d + "&output=json"}, "certificate-transparency subdomains of " + d + " (crt.sh)"},
			Step{[]string{"dnsrecon", "-d", d, "-t", "std"}, "standard DNS records of " + d},
			Step{[]string{"host", d}, "resolve " + d + " to its IP (enters scope)"},
			Step{[]string{"gau", "--subs", d}, "historical URLs/params for " + d + " (GAU / Wayback)"},
		)
		// Virtual-host discovery: brute the Host header to find vhosts served by the
		// same server that DNS does not expose. -ac auto-calibrates so a catch-all
		// vhost response is filtered by size, not status code.
		if t.Wordlist != "" {
			s = append(s, Step{[]string{"ffuf", "-u", "https://" + d, "-H", "Host: FUZZ." + d,
				"-w", t.Wordlist, "-ac", "-mc", "all", "-fc", "404", "-t", "40", "-maxtime", "150", "-s"},
				"virtual-host discovery on " + d + " (Host header fuzzing)"})
		}
	}
	// 2) Depth on each concrete host: broad port coverage (top 1000, not top 100).
	for _, h := range t.Hosts {
		if privileged {
			s = append(s, Step{[]string{"nmap", "-sV", "-Pn", "-n", "--top-ports", "1000", h}, "service/version scan of " + h + " (top 1000 ports)"})
		} else {
			s = append(s, Step{[]string{"nmap", "-sT", "-Pn", "-n", "--top-ports", "1000", h}, "TCP connect scan of " + h + " (top 1000 ports)"})
		}
	}
	// 3) Web surface on each endpoint: fingerprint, WAF, probe, crawl, and bounded
	// content discovery so hidden paths/params enter the attack surface.
	for _, u := range t.WebURLs {
		s = append(s,
			Step{[]string{"whatweb", u}, "fingerprint web tech at " + u},
			Step{[]string{"curl", "-skI", "--max-time", "10", u}, "read response headers of " + u},
			Step{[]string{"wafw00f", u}, "detect WAF/CDN in front of " + u},
			Step{[]string{"httpx", "-u", u, "-silent", "-title", "-td", "-status-code", "-server", "-ip"}, "probe " + u + " (title, tech, status, server)"},
			Step{[]string{"katana", "-u", u, "-silent", "-d", "2", "-jc"}, "crawl " + u + " for endpoints (depth 2, incl. JS)"},
			Step{[]string{"arjun", "-u", u, "-q"}, "discover hidden query/body parameters on " + u + " (arjun)"},
		)
		if t.Wordlist != "" {
			// -ac (auto-calibration) makes ffuf probe the target with random inputs,
			// measure the catch-all/wildcard response (size/words/lines) and auto-filter
			// it — so a server that answers every path with 200/400/403 does not flood
			// the results with false positives. -mc all lets the size/words/lines
			// calibration, not the status code, decide what is a real hit.
			s = append(s, Step{[]string{"ffuf", "-u", u + "/FUZZ", "-w", t.Wordlist,
				"-ac", "-mc", "all", "-fc", "404", "-t", "40", "-maxtime", "180", "-s"},
				"content discovery on " + u + " (bounded, wildcard-safe auto-calibration)"})
		}
	}
	return s
}

func vulnSteps(t Targets) []Step {
	var s []Step
	tags := strings.Join(dedupLower(t.Tags), ",")
	for _, u := range t.WebURLs {
		// Tag-aware nuclei: when the stack is fingerprinted, focus templates on it
		// (far faster + fewer false negatives than a blind full scan); otherwise run
		// the broad severity scan.
		nu := []string{"nuclei", "-u", u, "-jsonl", "-severity", "low,medium,high,critical"}
		rationale := "template-based vuln scan of " + u
		if tags != "" {
			nu = append(nu, "-tags", tags)
			rationale = "fingerprint-targeted nuclei (-tags " + tags + ") of " + u
		}
		s = append(s,
			Step{nu, rationale},
			Step{[]string{"nikto", "-host", u}, "web server misconfig scan of " + u},
		)
		if t.Wordlist != "" {
			s = append(s, Step{[]string{"ffuf", "-u", strings.TrimRight(u, "/") + "/FUZZ", "-w", t.Wordlist, "-ac", "-mc", "all", "-fc", "404"}, "content discovery on " + u})
		}
	}
	return s
}

// exploitSteps is the deterministic part of the exploitation phase: for each CVE
// found during vuln analysis, confirm/exploit it against the live target with that
// CVE's nuclei template (proof the target IS vulnerable). Full weaponization
// (sqlmap, PoCs) stays manual and approval-gated — this just turns "a CVE applies"
// into "the CVE is confirmed exploitable here". Every step still passes the guard,
// scope and approval gates when the engine runs it.
func exploitSteps(t Targets) []Step {
	cves := dedupLower(t.CVEs)
	if len(cves) == 0 || len(t.WebURLs) == 0 {
		return nil
	}
	ids := strings.Join(cves, ",")
	var s []Step
	for _, u := range t.WebURLs {
		s = append(s, Step{
			[]string{"nuclei", "-u", u, "-jsonl", "-id", ids},
			"confirm/exploit the identified CVEs (" + ids + ") against " + u,
		})
	}
	return s
}

// dedupLower lowercases, trims and de-duplicates a list, dropping empties.
func dedupLower(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range in {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}
