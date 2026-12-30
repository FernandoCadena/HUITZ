package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/llm"
	"github.com/fernandocadena/huitz/internal/playbook"
	"github.com/fernandocadena/huitz/internal/tools"
)

// doRunPlaybook executes the deterministic step sequence for a phase against the
// in-scope targets, reusing the normal run_tool path (guard/scope/approval/
// ingest) for each step. It gives a weak model a reliable way to cover a phase
// without hand-typing (and mis-typing) every command.
func (a *agent) doRunPlaybook(ctx context.Context, input json.RawMessage) (string, control) {
	var in struct {
		Phase string `json:"phase"`
	}
	_ = json.Unmarshal(input, &in)
	phase := domain.Phase(strings.ToLower(strings.TrimSpace(in.Phase)))
	if phase == "" {
		phase = a.task.Phase
	}
	if phase == "" {
		phase = domain.PhaseRecon
	}
	if !domain.ValidPhase(phase) {
		return "unknown phase " + in.Phase + "; valid: recon, vuln-analysis, exploitation, lateral-movement, privesc", ctrlContinue
	}

	targets := a.eng.buildTargets(ctx, a.task.CompanyID, a.task.ID)
	steps := playbook.Plan(phase, targets, a.eng.Cfg.Privileged)
	if len(steps) == 0 {
		return "No deterministic playbook for the " + domain.PhaseLabel(phase) + " phase (it is context-specific): drive it by hand with run_tool.", ctrlContinue
	}
	// Keep only steps whose tool is installed, so the exhaustive recon plan runs
	// clean on hosts that lack the optional tools (amass, gau, httpx, katana, ...).
	skipped := map[string]bool{}
	var avail []playbook.Step
	for _, st := range steps {
		if len(st.Argv) == 0 {
			continue
		}
		if tools.Present(st.Argv[0]) {
			avail = append(avail, st)
		} else {
			skipped[st.Argv[0]] = true
		}
	}
	steps = avail
	if len(steps) == 0 {
		return "The " + domain.PhaseLabel(phase) + " playbook needs tools that are not installed here. Run `huitz doctor`, install them, or drive the phase by hand with run_tool.", ctrlContinue
	}

	a.eng.audit(ctx, a.task, "playbook.run", string(phase),
		map[string]string{"steps": fmt.Sprint(len(steps))})

	var b strings.Builder
	fmt.Fprintf(&b, "Playbook for %s — %d step(s):\n", domain.PhaseLabel(phase), len(steps))
	ran := 0
	for _, st := range steps {
		tc := llm.ToolCall{Name: "run_tool"}
		raw, _ := json.Marshal(map[string]any{"argv": st.Argv, "rationale": "[playbook] " + st.Rationale})
		tc.Input = raw
		_, ctrl := a.doRunTool(ctx, tc.Input)
		ran++
		fmt.Fprintf(&b, "• %s\n", strings.Join(st.Argv, " "))
		if ctrl == ctrlBlock {
			b.WriteString("(paused: the step above needs operator approval; approve it or enable auto-approve, then run the playbook again to continue)\n")
			return b.String(), ctrlBlock
		}
		if a.task.Budget.ToolCalls > 0 && a.task.Spent.ToolCalls >= a.task.Budget.ToolCalls {
			b.WriteString("(stopped: tool-call budget reached)\n")
			break
		}
	}
	if len(skipped) > 0 {
		var names []string
		for n := range skipped {
			names = append(names, n)
		}
		sort.Strings(names)
		fmt.Fprintf(&b, "(skipped — not installed: %s; run `huitz doctor` to add them for wider coverage)\n", strings.Join(names, ", "))
	}
	fmt.Fprintf(&b, "Ran %d step(s). Results are in the asset graph and findings — review them, record_conclusion for what's solid, then advance_phase when the phase is done.", ran)
	return b.String(), ctrlContinue
}

// buildTargets assembles the planning inputs from the scope rules and the asset
// graph: registrable domains, concrete hosts/IPs, and web endpoints to probe.
func (e *Engine) buildTargets(ctx context.Context, companyID, taskID string) playbook.Targets {
	var t playbook.Targets
	domSeen, hostSeen, urlSeen := map[string]bool{}, map[string]bool{}, map[string]bool{}
	addDomain := func(d string) {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(strings.TrimPrefix(d, "*."), ".")
		if d != "" && !domSeen[d] {
			domSeen[d] = true
			t.Domains = append(t.Domains, d)
		}
	}
	addHost := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" && !hostSeen[h] {
			hostSeen[h] = true
			t.Hosts = append(t.Hosts, h)
		}
	}
	addURL := func(u string) {
		u = strings.TrimSpace(u)
		if u != "" && !urlSeen[u] {
			urlSeen[u] = true
			t.WebURLs = append(t.WebURLs, u)
		}
	}

	rules, _ := e.Store.ListScopeRules(ctx, companyID)
	for _, r := range rules {
		if r.Kind == "domain" {
			addDomain(r.Value)
		}
	}
	assets, _ := e.Store.ListAssets(ctx, companyID)
	for _, as := range assets {
		switch as.Kind {
		case domain.AssetHost:
			addHost(as.Value)
		case domain.AssetDomain:
			addDomain(as.Value)
			addHost(as.Value)
		case domain.AssetEndpoint:
			addURL(as.Value)
		case domain.AssetService:
			// "host:port" with a service attr → build a URL for web services.
			host, port, _ := strings.Cut(as.Value, ":")
			svc := strings.ToLower(as.Attrs["service"])
			switch {
			case strings.Contains(svc, "https") || port == "443" || port == "8443":
				addURL("https://" + as.Value)
			case strings.Contains(svc, "http") || port == "80" || port == "8080" || port == "8000":
				addURL("http://" + as.Value)
			}
			addHost(host)
		}
	}
	// Default web endpoints for each in-scope domain so a fresh engagement still
	// has something to probe before any ports are known.
	for _, d := range t.Domains {
		addURL("https://" + d)
		addURL("http://" + d)
	}
	t.Wordlist = firstWordlistFile()

	// Fingerprinted tags + identified CVEs from this task's conclusions: focus
	// nuclei with -tags in vuln-analysis, and confirm the CVEs with -id in the
	// exploitation phase. Bounded so the flag lists stay sane.
	tagSeen, cveSeen := map[string]bool{}, map[string]bool{}
	concls, _ := e.Store.ListConclusions(ctx, taskID)
	for _, c := range concls {
		for _, m := range productVersionRe.FindAllStringSubmatch(c.Statement, -1) {
			if p, ok := parsePV(m[1], m[2]); ok && !tagSeen[p.product] && len(t.Tags) < 10 {
				tagSeen[p.product] = true
				t.Tags = append(t.Tags, p.product)
			}
		}
		for _, cve := range cveRe.FindAllString(c.Statement, -1) {
			cve = strings.ToUpper(cve)
			if !cveSeen[cve] && len(t.CVEs) < 25 {
				cveSeen[cve] = true
				t.CVEs = append(t.CVEs, cve)
			}
		}
	}

	sort.Strings(t.Domains)
	sort.Strings(t.Hosts)
	sort.Strings(t.WebURLs)
	sort.Strings(t.Tags)
	sort.Strings(t.CVEs)
	return t
}

// cveRe matches CVE identifiers in free text, e.g. CVE-2021-44228.
var cveRe = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,7}`)

// firstWordlistFile returns a content-discovery wordlist file that exists on the
// host, or "" when none is found (then the playbook skips ffuf).
func firstWordlistFile() string {
	for _, p := range []string{
		"/usr/share/wordlists/dirb/common.txt",
		"/usr/share/seclists/Discovery/Web-Content/common.txt",
		"/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt",
	} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}
