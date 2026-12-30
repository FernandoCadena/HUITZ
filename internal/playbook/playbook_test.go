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
	if !strings.Contains(joined, "nmap -sT -Pn -n --top-ports 1000 10.0.0.1") {
		t.Errorf("unprivileged recon should use connect scan, got:\n%s", joined)
	}
	pr := Plan(domain.PhaseRecon, tg, true)
	pj := ""
	for _, s := range pr {
		pj += strings.Join(s.Argv, " ") + "\n"
	}
	if !strings.Contains(pj, "nmap -sV -Pn -n --top-ports 1000 10.0.0.1") {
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

func TestReconPlanExhaustive(t *testing.T) {
	tg := Targets{
		Domains:  []string{"example.com"},
		WebURLs:  []string{"https://example.com"},
		Wordlist: "/usr/share/wordlists/dirb/common.txt",
	}
	var j string
	for _, s := range Plan(domain.PhaseRecon, tg, false) {
		j += strings.Join(s.Argv, " ") + "\n"
	}
	// breadth sources
	for _, want := range []string{
		"subfinder -d example.com -silent -all",
		"amass enum -passive -d example.com",
		"crt.sh/?q=example.com",
		"gau --subs example.com",
		// web depth
		"wafw00f https://example.com",
		"httpx -u https://example.com",
		"katana -u https://example.com",
		"ffuf -u https://example.com/FUZZ -w /usr/share/wordlists/dirb/common.txt",
		// vhost + parameter discovery
		"ffuf -u https://example.com -H Host: FUZZ.example.com",
		"arjun -u https://example.com",
	} {
		if !strings.Contains(j, want) {
			t.Errorf("exhaustive recon missing %q, got:\n%s", want, j)
		}
	}
	// without a wordlist, no content-discovery step
	var j2 string
	for _, s := range Plan(domain.PhaseRecon, Targets{WebURLs: []string{"https://x.com"}}, false) {
		j2 += strings.Join(s.Argv, " ") + "\n"
	}
	if strings.Contains(j2, "ffuf") {
		t.Errorf("no wordlist should mean no ffuf step, got:\n%s", j2)
	}
}

func TestVulnTagsAndExploitCVEs(t *testing.T) {
	tg := Targets{
		WebURLs: []string{"https://example.com"},
		Tags:    []string{"nginx", "WordPress", "nginx"}, // deduped + lowered
		CVEs:    []string{"CVE-2021-44228", "cve-2017-5638"},
	}
	// vuln: nuclei focused by -tags
	var v string
	for _, s := range Plan(domain.PhaseVuln, tg, false) {
		v += strings.Join(s.Argv, " ") + "\n"
	}
	if !strings.Contains(v, "nuclei -u https://example.com -jsonl -severity low,medium,high,critical -tags nginx,wordpress") {
		t.Fatalf("expected tag-focused nuclei, got:\n%s", v)
	}
	// exploitation: nuclei -id with the CVEs
	var e string
	for _, s := range Plan(domain.PhaseExploit, tg, false) {
		e += strings.Join(s.Argv, " ") + "\n"
	}
	if !strings.Contains(e, "nuclei -u https://example.com -jsonl -id cve-2021-44228,cve-2017-5638") {
		t.Fatalf("expected CVE-id exploitation step, got:\n%s", e)
	}
	// no CVEs → no deterministic exploitation steps
	if s := Plan(domain.PhaseExploit, Targets{WebURLs: []string{"https://x"}}, false); s != nil {
		t.Fatalf("no CVEs should yield no exploit steps, got %v", s)
	}
}
