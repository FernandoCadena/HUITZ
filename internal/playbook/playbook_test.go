package playbook

import (
	"strings"
	"testing"

	"github.com/fernandocadena/huitz/internal/domain"
)

func TestReconPlanUnprivilegedVsPrivileged(t *testing.T) {
	tg := Targets{Domains: []string{"example.com"}, Hosts: []string{"10.0.0.1"}, WebURLs: []string{"https://example.com"}}
	un := Plan(domain.PhaseRecon, tg, false)
	joined := ""
	for _, s := range un {
		joined += strings.Join(s.Argv, " ") + "\n"
	}
	if !strings.Contains(joined, "subfinder -d example.com") {
		t.Error("recon should enumerate subdomains")
	}
	if !strings.Contains(joined, "nmap -sT -Pn -n -F 10.0.0.1") {
		t.Errorf("unprivileged recon should use connect scan, got:\n%s", joined)
	}
	pr := Plan(domain.PhaseRecon, tg, true)
	pj := ""
	for _, s := range pr {
		pj += strings.Join(s.Argv, " ") + "\n"
	}
	if !strings.Contains(pj, "nmap -sV -Pn -n -F 10.0.0.1") {
		t.Errorf("privileged recon should use -sV, got:\n%s", pj)
	}
}

func TestVulnPlan(t *testing.T) {
	tg := Targets{WebURLs: []string{"https://example.com"}, Wordlist: "/usr/share/wordlists/dirb/common.txt"}
	st := Plan(domain.PhaseVuln, tg, false)
	j := ""
	for _, s := range st {
		j += strings.Join(s.Argv, " ") + "\n"
	}
	if !strings.Contains(j, "nuclei -u https://example.com -jsonl") {
		t.Errorf("vuln plan should run nuclei -jsonl, got:\n%s", j)
	}
	if !strings.Contains(j, "ffuf -u https://example.com/FUZZ -w /usr/share/wordlists/dirb/common.txt") {
		t.Errorf("vuln plan should fuzz with the wordlist, got:\n%s", j)
	}
}

func TestExploitPlanEmpty(t *testing.T) {
	if s := Plan(domain.PhaseExploit, Targets{WebURLs: []string{"https://x"}}, false); s != nil {
		t.Fatalf("exploitation is manual; expected no fixed steps, got %v", s)
	}
}
