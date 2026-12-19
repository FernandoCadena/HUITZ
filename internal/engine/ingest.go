package engine

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/ingest"
	"github.com/fernandocadena/huitz/internal/scope"
)

// ingestOutput is the agent-side wrapper over Engine.ingestCommand.
func (a *agent) ingestOutput(ctx context.Context, toolName string, cmd domain.Command) string {
	return a.eng.ingestCommand(ctx, a.task.CompanyID, a.task.ID, a.policy, toolName, cmd)
}

// ingestCommand parses a finished command's output into asset-graph candidates,
// scope-filters them, writes the in-scope ones back, links their edges, and
// returns a one-line summary. Out-of-scope discoveries are dropped, never
// recorded.
func (e *Engine) ingestCommand(ctx context.Context, companyID, taskID string, policy *scope.Policy, toolName string, cmd domain.Command) string {
	if cmd.ExitCode != 0 || cmd.Stdout == "" {
		return ""
	}
	res := ingest.Parse(toolName, cmd.Stdout)
	if len(res.Assets) == 0 && len(res.Findings) == 0 {
		return ""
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
		_, err := e.Store.UpsertFinding(ctx, domain.Finding{
			CompanyID: companyID, TaskID: taskID, Title: f.Title,
			Severity: domain.Severity(f.Severity), Summary: f.Summary,
			Evidence: f.Evidence, CommandIDs: []string{cmd.ID}, State: domain.FindingProposed,
			Fingerprint: "auto:" + toolName + ":" + f.Title + ":" + f.Host,
		})
		if err == nil {
			nf++
		}
	}
	if nf > 0 {
		_ = e.Store.Audit(ctx, domain.AuditEvent{CompanyID: companyID, TaskID: taskID,
			Kind: "findings.ingested", Message: toolName, Fields: map[string]string{"count": fmt.Sprint(nf)}})
	}

	if len(ids) == 0 && nf == 0 {
		return ""
	}
	out := ""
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
