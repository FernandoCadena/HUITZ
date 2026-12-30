package engine

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/ingest"
	"github.com/fernandocadena/huitz/internal/scope"
)

// ingestOutput is the agent-side wrapper over Engine.ingestCommand.
func (a *agent) ingestOutput(ctx context.Context, toolName string, cmd domain.Command) string {
	return a.eng.ingestCommand(ctx, a.task.CompanyID, a.task.ID, a.task.Phase, a.policy, toolName, cmd)
}

// ingestCommand parses a finished command's output into asset-graph candidates,
// scope-filters them, writes the in-scope ones back, links their edges, and
// returns a one-line summary. Out-of-scope discoveries are dropped, never
// recorded.
func (e *Engine) ingestCommand(ctx context.Context, companyID, taskID string, phase domain.Phase, policy *scope.Policy, toolName string, cmd domain.Command) string {
	if cmd.ExitCode != 0 || cmd.Stdout == "" {
		return ""
	}
	fn := e.ingestFunctionality(ctx, companyID, taskID, phase, toolName, cmd)
	// Fingerprint→version→CVE: pull every product+version pair out of the recon
	// output and research their CVEs/exploits in the BACKGROUND, in parallel, so the
	// brain gets intel for all fingerprinted services at once — not one per turn, and
	// without waiting on the network mid-turn. Deduped per task by researchOne.
	if e.Cfg.AutoCVEResearch {
		if pairs := detectVersionPairs(toolName, cmd.Stdout); len(pairs) > 0 {
			bgTask := domain.Task{ID: taskID, CompanyID: companyID, Phase: phase}
			go func() {
				bg, cancel := context.WithTimeout(context.Background(), 90*time.Second)
				defer cancel()
				_ = e.researchVersions(bg, bgTask, nil, pairs)
			}()
		}
	}
	res := ingest.Parse(toolName, cmd.Stdout)
	if len(res.Assets) == 0 && len(res.Findings) == 0 {
		return fn
	}
	ids := map[string]string{} // candidate value -> stored asset id
	counts := map[domain.AssetKind]int{}
	for _, cand := range res.Assets {
		// An IP discovered for the engagement (a resolved host) is part of the
		// authorized target: add it to the live scope so follow-up tools can
		// reach it. The never-list still blocks reserved/internal IPs, so a
		// domain pointing at loopback/metadata/RFC1918 is never auto-scoped.
		if cand.Kind == domain.AssetHost && policy != nil {
			if added, cidr := policy.AllowDiscoveredIP(cand.Value); added {
				if _, err := e.Store.AddScopeRule(ctx, companyID, "cidr", cidr, "auto: resolved from in-scope domain"); err == nil {
					_ = e.Store.Audit(ctx, domain.AuditEvent{CompanyID: companyID, TaskID: taskID,
						Kind: "scope.autoadded", Message: cidr, Fields: map[string]string{"ip": cand.Value}})
				}
			}
		}
		// Auto-expand scope to a discovered subdomain of an already-in-scope domain
		// (so a bare example.com rule comes to cover api.example.com as recon finds
		// it). Never widens to an unrelated registrable domain; gated by config.
		if policy != nil && e.Cfg.AutoScopeSubdomains {
			if host := scopeHostOf(cand); host != "" {
				if added, h := policy.AllowDiscoveredHost(host); added {
					if _, err := e.Store.AddScopeRule(ctx, companyID, "domain", h, "auto: subdomain of in-scope domain"); err == nil {
						_ = e.Store.Audit(ctx, domain.AuditEvent{CompanyID: companyID, TaskID: taskID,
							Kind: "scope.autoadded", Message: h, Fields: map[string]string{"subdomain": h}})
					}
				}
			}
		}
		if host := scopeHostOf(cand); host != "" && policy != nil {
			if d := policy.AllowHost(host); !d.Allowed {
				continue // out of scope: drop silently
			}
		}
		asset, err := e.Store.UpsertAsset(ctx, domain.Asset{
			CompanyID: companyID, Kind: cand.Kind, Value: cand.Value,
			Attrs: cand.Attrs, FirstTask: taskID,
		})
		if err != nil {
			continue
		}
		if _, seen := ids[cand.Value]; !seen {
			counts[cand.Kind]++
		}
		ids[cand.Value] = asset.ID
	}
	for _, ed := range res.Edges {
		from, ok1 := ids[ed.FromValue]
		to, ok2 := ids[ed.ToValue]
		if ok1 && ok2 {
			_ = e.Store.LinkAssets(ctx, companyID, from, to, ed.Relation)
		}
	}
	// Structured findings (e.g. nuclei): record each, scope-filtered, bound to the
	// command that produced it — so a parser-detected vuln becomes a real finding
	// without the LLM transcribing it.
	nf := 0
	for _, f := range res.Findings {
		if f.Host != "" && policy != nil {
			if d := policy.AllowHost(f.Host); !d.Allowed {
				continue
			}
		}
		saved, err := e.Store.UpsertFinding(ctx, domain.Finding{
			CompanyID: companyID, TaskID: taskID, Title: f.Title,
			Severity: domain.Severity(f.Severity), Summary: f.Summary,
			Evidence: f.Evidence, CommandIDs: []string{cmd.ID}, State: domain.FindingProposed,
			Fingerprint: "auto:" + toolName + ":" + f.Title + ":" + f.Host,
		})
		if err == nil {
			nf++
			e.notifyFinding(ctx, companyID, taskID, saved)
		}
	}
	if nf > 0 {
		_ = e.Store.Audit(ctx, domain.AuditEvent{CompanyID: companyID, TaskID: taskID,
			Kind: "findings.ingested", Message: toolName, Fields: map[string]string{"count": fmt.Sprint(nf)}})
	}

	if len(ids) == 0 && nf == 0 {
		return fn
	}
	out := fn
	if len(ids) > 0 {
		_ = e.Store.Audit(ctx, domain.AuditEvent{CompanyID: companyID, TaskID: taskID,
			Kind: "assets.ingested", Message: toolName, Fields: map[string]string{"count": fmt.Sprint(len(ids))}})
		out += "\n[huitz] auto-ingested into the asset graph: " + summarizeCounts(counts)
	}
	if nf > 0 {
		out += fmt.Sprintf("\n[huitz] auto-recorded %d finding(s) from %s output", nf, toolName)
	}
	return out
}

// scopeHostOf returns the host to scope-check for a candidate asset, or "" when
// the kind carries no checkable host (e.g. a credential).
func scopeHostOf(a ingest.Asset) string {
	switch a.Kind {
	case domain.AssetDomain, domain.AssetHost:
		return a.Value
	case domain.AssetService:
		if h, _, ok := strings.Cut(a.Value, ":"); ok {
			return h
		}
		return a.Value
	case domain.AssetEndpoint:
		if u, err := url.Parse(a.Value); err == nil && u.Host != "" {
			return u.Hostname()
		}
	}
	return ""
}

func summarizeCounts(counts map[domain.AssetKind]int) string {
	var parts []string
	for _, k := range []domain.AssetKind{domain.AssetDomain, domain.AssetHost, domain.AssetService, domain.AssetEndpoint} {
		if counts[k] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
		}
	}
	return strings.Join(parts, ", ")
}

// funcSignal is one auto-detected application-functionality fact: a surface the
// brain should reason vuln classes about (upload, JSON, XML, serialized, GraphQL).
// It also carries a short coverage-frontier label/kind so the detection becomes a
// trackable pending worklist item, not just a conclusion.
type funcSignal struct {
	statement  string
	confidence string
	coverLabel string // short worklist label for the coverage frontier ("" = none)
	coverKind  string // coverage kind/category
}

var (
	reMultipart   = regexp.MustCompile(`(?i)multipart/form-data|enctype=["']?multipart`)
	reFileInput   = regexp.MustCompile(`(?i)<input[^>]+type=["']?file`)
	reJSONCT      = regexp.MustCompile(`(?i)content-type:\s*application/(?:json|.*\+json)`)
	reXMLCT       = regexp.MustCompile(`(?i)content-type:\s*(?:text|application)/.*xml`)
	reXMLBody     = regexp.MustCompile(`(?i)<\?xml\s|<soap(?:env)?:|:Envelope|\.wsdl\b`)
	reViewState   = regexp.MustCompile(`(?i)__VIEWSTATE`)
	rePHPSerial   = regexp.MustCompile(`[aOs]:\d+:\{|[aOs]:\d+:"`)
	reJavaSerial  = regexp.MustCompile(`rO0[AB]|\xac\xed\x00\x05`)
	reDotNetBF    = regexp.MustCompile(`AAEAAAD/////`)
	reGraphQL     = regexp.MustCompile(`(?i)/graphql\b|["']__schema["']|["']__typename["']`)
	reGraphQLPath = regexp.MustCompile(`(?i)\bgraphql\b`)
	reQueryParam  = regexp.MustCompile(`[?&]([A-Za-z0-9_.\-]{1,40})=`)
)

// paramClass maps a vuln class to the parameter names that commonly expose it and
// the guidance for testing it. First match wins per parameter (priority order).
type paramClass struct {
	label string // conclusion phrasing
	skill string // offensive-* skill to load
	kind  string // coverage-frontier kind
	names map[string]struct{}
}

func pset(ss ...string) map[string]struct{} {
	m := make(map[string]struct{}, len(ss))
	for _, s := range ss {
		m[s] = struct{}{}
	}
	return m
}

var paramClasses = []paramClass{
	{"LFI / path-traversal / SSTI", "offensive-ssti", "lfi", pset(
		"file", "path", "template", "tpl", "include", "inc", "page", "pg", "doc", "document",
		"folder", "dir", "download", "load", "read", "view", "cat", "detail", "conf", "config", "lang", "locale")},
	{"SSRF / open-redirect", "offensive-ssrf", "ssrf", pset(
		"url", "uri", "dest", "destination", "redirect", "redir", "next", "returnurl", "return_url",
		"continue", "callback", "cb", "feed", "host", "site", "proxy", "link", "out", "to", "domain",
		"fetch", "open", "target", "window", "reference", "ref", "image_url", "imageurl")},
	{"IDOR / broken object-level authz", "offensive-idor", "idor", pset(
		"id", "uid", "userid", "user_id", "user", "account", "acct", "order", "orderid", "order_id",
		"invoice", "num", "number", "pid", "gid", "doc_id", "record", "customer", "cid", "profile")},
	{"command injection / RCE", "offensive-rce", "rce", pset(
		"cmd", "exec", "command", "run", "ping", "exe", "code", "func", "process", "query_cmd")},
	{"SQLi / reflected XSS", "offensive-sqli", "injection", pset(
		"q", "s", "search", "query", "keyword", "term", "name", "msg", "message", "comment",
		"title", "content", "subject", "filter", "sort", "order_by", "email")},
}

// detectParams scans tool output (crawled/discovered URLs) for query parameters
// whose names commonly expose a vuln class, and returns one hint per (class,param)
// so the brain knows exactly where to aim LFI/SSRF/IDOR/RCE/SQLi tests. Tentative
// by nature — the name is a hint, not proof.
func detectParams(out string) []funcSignal {
	ms := reQueryParam.FindAllStringSubmatch(out, -1)
	if len(ms) == 0 {
		return nil
	}
	seen := map[string]struct{}{}
	var sigs []funcSignal
	for _, m := range ms {
		name := strings.ToLower(m[1])
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		for _, pc := range paramClasses {
			if _, ok := pc.names[name]; ok {
				sigs = append(sigs, funcSignal{
					statement:  "Parameter `" + name + "` observed — " + pc.label + " candidate; test it (see " + pc.skill + ")",
					confidence: "tentative",
					coverLabel: "Param `" + name + "`: test " + pc.kind,
					coverKind:  pc.kind,
				})
				break // first (highest-priority) class wins for this name
			}
		}
		if len(sigs) >= 15 { // cap to avoid flooding the truth list from one crawl
			break
		}
	}
	return sigs
}

// detectFunctionality scans a tool's output for application-functionality signals
// and returns the vuln-surface facts they imply. Pure + table-driven so it is
// unit-testable and cheap to run on every ingested command.
func detectFunctionality(out string) []funcSignal {
	var sigs []funcSignal
	add := func(cond bool, stmt, conf, coverLabel, coverKind string) {
		if cond {
			sigs = append(sigs, funcSignal{stmt, conf, coverLabel, coverKind})
		}
	}
	add(reMultipart.MatchString(out) || reFileInput.MatchString(out),
		"Application exposes file-upload functionality — test upload bypasses (extension/content-type/magic-byte/polyglot) and chain to webshell RCE or stored XSS (see bb-file-upload)", "likely",
		"File upload: test bypass → webshell/RCE", "upload")
	add(reJSONCT.MatchString(out),
		"Application accepts JSON input — reason mass-assignment, type juggling, NoSQL injection and JSON deserialization", "likely",
		"JSON input: test mass-assignment/NoSQL/deser", "injection")
	add(reXMLCT.MatchString(out) || reXMLBody.MatchString(out),
		"Application accepts XML/SOAP input — XXE candidate (file read, SSRF, OOB); see offensive-xxe", "likely",
		"XML/SOAP input: test XXE", "xxe")
	add(reViewState.MatchString(out),
		"ASP.NET __VIEWSTATE present — test ViewState deserialization / MAC-disabled and padding-oracle", "likely",
		"ASP.NET ViewState: test deserialization", "deserialization")
	add(reJavaSerial.MatchString(out),
		"Java serialized object observed (rO0/AC ED) — insecure deserialization candidate (ysoserial); see offensive-deserialization", "likely",
		"Java serialized data: test deserialization", "deserialization")
	add(rePHPSerial.MatchString(out),
		"PHP serialized data observed (O:/a:) — PHP object injection candidate; see offensive-deserialization", "tentative",
		"PHP serialized data: test object injection", "deserialization")
	add(reDotNetBF.MatchString(out),
		".NET BinaryFormatter blob observed (AAEAAAD) — insecure deserialization candidate", "likely",
		".NET BinaryFormatter: test deserialization", "deserialization")
	add(reGraphQL.MatchString(out) || reGraphQLPath.MatchString(out),
		"GraphQL endpoint present — test introspection, batching and injection; see offensive-graphql", "likely",
		"GraphQL: test introspection/injection", "graphql")
	return sigs
}

// ingestFunctionality records newly-detected functionality signals as conclusions
// (deduped by statement per task) so the brain reasons the applicable vuln classes
// without the LLM having to notice the signal itself. Returns a one-line summary.
func (e *Engine) ingestFunctionality(ctx context.Context, companyID, taskID string, phase domain.Phase, toolName string, cmd domain.Command) string {
	hay := cmd.Stdout
	if len(hay) > 1<<20 { // cap the scan at 1 MiB of output
		hay = hay[:1<<20]
	}
	sigs := append(detectFunctionality(hay), detectParams(hay)...)
	if len(sigs) == 0 {
		return ""
	}
	if phase == "" {
		phase = domain.PhaseRecon
	}
	n := 0
	for _, s := range sigs {
		// Every signal also becomes a PENDING coverage-frontier item (deduped by
		// label) so the planner has an explicit worklist of vuln classes to test
		// and does not finish while surfaces remain untested.
		if s.coverLabel != "" {
			_, _ = e.Store.AddCoverage(ctx, domain.CoverageItem{
				TaskID: taskID, Label: s.coverLabel, Kind: s.coverKind,
				Status: domain.CoveragePending, Note: "auto-detected in " + toolName,
			})
		}
		if exists, _ := e.Store.HasConclusion(ctx, taskID, s.statement); exists {
			continue
		}
		_, err := e.Store.AddConclusion(ctx, domain.Conclusion{
			TaskID: taskID, CompanyID: companyID, Phase: phase,
			Statement: s.statement, Confidence: s.confidence,
			Basis: "auto-detected in " + toolName + " output",
		})
		if err == nil {
			n++
		}
	}
	if n == 0 {
		return ""
	}
	_ = e.Store.Audit(ctx, domain.AuditEvent{CompanyID: companyID, TaskID: taskID,
		Kind: "functionality.detected", Message: toolName, Fields: map[string]string{"count": fmt.Sprint(n)}})
	return fmt.Sprintf("\n[huitz] auto-detected %d functionality surface(s) — recorded as conclusions + coverage-frontier items to test", n)
}
