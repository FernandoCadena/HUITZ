package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/guard"
	"github.com/fernandocadena/huitz/internal/llm"
	"github.com/fernandocadena/huitz/internal/sandbox"
)

// agentTools declares the tools the LLM agent may call. These are HUITZ
// primitives, not shell access: run_tool is the only path to execution and it
// is fully gated.
func agentTools() []llm.ToolSpec { return toolSpecs }

var toolSpecs = buildToolSpecs()

func buildToolSpecs() []llm.ToolSpec {
	obj := func(props map[string]any, required ...string) json.RawMessage {
		return mustSchema(map[string]any{
			"type":       "object",
			"properties": props,
			"required":   required,
		})
	}
	str := map[string]any{"type": "string"}
	strArr := map[string]any{"type": "array", "items": map[string]any{"type": "string"}}
	return []llm.ToolSpec{
		{
			Name:        "run_tool",
			Description: "Run a security tool against an in-scope target. The argv is vetted by the guard (allow/deny/needs-approval) and the scope policy before it runs in the sandbox. Returns the captured output or a gate decision.",
			Schema: obj(map[string]any{
				"argv":      strArr,
				"rationale": str,
				"intent_id": str,
			}, "argv", "rationale"),
		},
		{
			Name:        "add_intent",
			Description: "Record a node in the exploration graph: something you decided to try and why. Call this before acting so the audit trail shows your plan.",
			Schema: obj(map[string]any{
				"summary":   str,
				"rationale": str,
				"parent_id": str,
			}, "summary"),
		},
		{
			Name:        "record_asset",
			Description: "Write a discovered asset back to the shared asset graph (domain, host, service, endpoint, credential). Deduplicated per company.",
			Schema: obj(map[string]any{
				"kind":      str,
				"value":     str,
				"attrs":     map[string]any{"type": "object"},
				"link_from": str,
				"relation":  str,
			}, "kind", "value"),
		},
		{
			Name:        "record_finding",
			Description: "Propose a finding bound to the commands that prove it. Severity is one of info, low, medium, high, critical.",
			Schema: obj(map[string]any{
				"title":       str,
				"severity":    str,
				"summary":     str,
				"evidence":    str,
				"command_ids": strArr,
				"asset_ids":   strArr,
			}, "title", "severity", "summary"),
		},
		{
			Name:        "complete",
			Description: "Finish the task. Call when the goal is met or no safe further progress is possible.",
			Schema:      obj(map[string]any{"summary": str}, "summary"),
		},
	}
}

func (a *agent) dispatch(ctx context.Context, tc llm.ToolCall) (string, control) {
	switch tc.Name {
	case "run_tool":
		return a.doRunTool(ctx, tc.Input)
	case "add_intent":
		return a.doAddIntent(ctx, tc.Input)
	case "record_asset":
		return a.doRecordAsset(ctx, tc.Input)
	case "record_finding":
		return a.doRecordFinding(ctx, tc.Input)
	case "complete":
		var in struct {
			Summary string `json:"summary"`
		}
		_ = json.Unmarshal(tc.Input, &in)
		a.eng.audit(ctx, a.task, "task.complete", in.Summary, nil)
		return in.Summary, ctrlComplete
	default:
		return "unknown tool: " + tc.Name, ctrlContinue
	}
}

func (a *agent) doRunTool(ctx context.Context, input json.RawMessage) (string, control) {
	var in struct {
		Argv      []string `json:"argv"`
		Rationale string   `json:"rationale"`
		IntentID  string   `json:"intent_id"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return "invalid input: " + err.Error(), ctrlContinue
	}
	if len(in.Argv) == 0 {
		return "run_tool requires a non-empty argv", ctrlContinue
	}

	// Tool-call budget.
	if a.task.Budget.ToolCalls > 0 && a.task.Spent.ToolCalls >= a.task.Budget.ToolCalls {
		return "tool-call budget exhausted; wrap up and call complete", ctrlContinue
	}

	dec := a.eng.Guard.Evaluate(in.Argv)
	fields := map[string]string{"argv": strings.Join(in.Argv, " "), "verdict": dec.Verdict.String()}
	switch dec.Verdict {
	case guard.Deny:
		a.eng.audit(ctx, a.task, "gate.denied", dec.Reason, fields)
		return "DENIED by guard: " + dec.Reason + ". Do not retry; choose another approach.", ctrlContinue

	case guard.NeedApproval:
		appr, _ := a.eng.Store.CreateApproval(ctx, domain.Approval{
			TaskID:   a.task.ID,
			IntentID: in.IntentID,
			Reason:   dec.Reason,
			Argv:     in.Argv,
		})
		a.eng.audit(ctx, a.task, "approval.requested", dec.Reason, map[string]string{"approval_id": appr.ID, "argv": strings.Join(in.Argv, " ")})
		return fmt.Sprintf("BLOCKED: operator approval required (approval %s). The task will pause; the command runs only if approved.", appr.ID), ctrlBlock

	default: // Allow
		res, err := a.runner.Run(ctx, sandbox.Request{TaskID: a.task.ID, IntentID: in.IntentID, Argv: in.Argv})
		if err != nil {
			return "sandbox error: " + err.Error(), ctrlContinue
		}
		cmd, _ := a.eng.Store.RecordCommand(ctx, res.Command)
		a.task.Spent.ToolCalls++
		_ = a.eng.Store.UpdateTaskSpent(ctx, a.task.ID, a.task.Spent)
		if res.Refused != "" {
			a.eng.audit(ctx, a.task, "tool.refused", res.Refused, fields)
			return "sandbox refused: " + res.Refused, ctrlContinue
		}
		a.eng.audit(ctx, a.task, "tool.run", strings.Join(in.Argv, " "), map[string]string{"command_id": cmd.ID, "exit": fmt.Sprint(cmd.ExitCode)})
		out := formatCommandResult(cmd)
		if summary := a.ingestOutput(ctx, baseExe(in.Argv[0]), cmd); summary != "" {
			out += summary
		}
		return out, ctrlContinue
	}
}

// baseExe returns the program's base name (so "/usr/bin/nmap" ingests as nmap).
func baseExe(p string) string {
	if i := strings.LastIndexAny(p, "/\\"); i >= 0 {
		return p[i+1:]
	}
	return p
}

func (a *agent) doAddIntent(ctx context.Context, input json.RawMessage) (string, control) {
	var in struct {
		Summary   string `json:"summary"`
		Rationale string `json:"rationale"`
		ParentID  string `json:"parent_id"`
	}
	_ = json.Unmarshal(input, &in)
	if strings.TrimSpace(in.Summary) == "" {
		return "add_intent requires a summary", ctrlContinue
	}
	intent, err := a.eng.Store.CreateIntent(ctx, domain.Intent{
		TaskID: a.task.ID, ParentID: in.ParentID, Summary: in.Summary, Rationale: in.Rationale,
		State: domain.IntentRunning,
	})
	if err != nil {
		return "could not record intent: " + err.Error(), ctrlContinue
	}
	return "intent recorded: " + intent.ID, ctrlContinue
}

func (a *agent) doRecordAsset(ctx context.Context, input json.RawMessage) (string, control) {
	var in struct {
		Kind     string            `json:"kind"`
		Value    string            `json:"value"`
		Attrs    map[string]string `json:"attrs"`
		LinkFrom string            `json:"link_from"`
		Relation string            `json:"relation"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return "invalid input: " + err.Error(), ctrlContinue
	}
	if in.Kind == "" || in.Value == "" {
		return "record_asset requires kind and value", ctrlContinue
	}
	asset, err := a.eng.Store.UpsertAsset(ctx, domain.Asset{
		CompanyID: a.task.CompanyID, Kind: domain.AssetKind(in.Kind), Value: in.Value,
		Attrs: in.Attrs, FirstTask: a.task.ID,
	})
	if err != nil {
		return "could not record asset: " + err.Error(), ctrlContinue
	}
	if in.LinkFrom != "" {
		rel := in.Relation
		if rel == "" {
			rel = "related"
		}
		_ = a.eng.Store.LinkAssets(ctx, a.task.CompanyID, in.LinkFrom, asset.ID, rel)
	}
	a.eng.audit(ctx, a.task, "asset.recorded", in.Kind+":"+in.Value, map[string]string{"asset_id": asset.ID})
	return "asset recorded: " + asset.ID, ctrlContinue
}

func (a *agent) doRecordFinding(ctx context.Context, input json.RawMessage) (string, control) {
	var in struct {
		Title      string   `json:"title"`
		Severity   string   `json:"severity"`
		Summary    string   `json:"summary"`
		Evidence   string   `json:"evidence"`
		CommandIDs []string `json:"command_ids"`
		AssetIDs   []string `json:"asset_ids"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return "invalid input: " + err.Error(), ctrlContinue
	}
	sev := normalizeSeverity(in.Severity)
	// Bind the finding to the HTTP traffic captured for this task so it keeps its
	// "receipts": the exact, verifiable request/response flows in the ledger.
	evIDs := a.recentTrafficEvidence(ctx, 10)
	f, err := a.eng.Store.UpsertFinding(ctx, domain.Finding{
		CompanyID: a.task.CompanyID, TaskID: a.task.ID, Title: in.Title, Severity: sev,
		Summary: in.Summary, Evidence: in.Evidence, AssetIDs: in.AssetIDs, CommandIDs: in.CommandIDs,
		EvidenceIDs: evIDs,
		Fingerprint: fingerprint(a.task.CompanyID, in.Title, sev, in.AssetIDs),
	})
	if err != nil {
		return "could not record finding: " + err.Error(), ctrlContinue
	}
	a.eng.audit(ctx, a.task, "finding.proposed", in.Title, map[string]string{"finding_id": f.ID, "severity": string(sev)})
	return "finding recorded: " + f.ID, ctrlContinue
}

// recentTrafficEvidence returns the ids of up to n most recent traffic-evidence
// records for the task, newest last, so findings bind to their captured flows.
func (a *agent) recentTrafficEvidence(ctx context.Context, n int) []string {
	recs, err := a.eng.Store.ListEvidence(ctx, a.task.ID)
	if err != nil || len(recs) == 0 {
		return nil
	}
	var ids []string
	for _, e := range recs {
		if e.Kind == domain.EvidenceTraffic {
			ids = append(ids, e.ID)
		}
	}
	if len(ids) > n {
		ids = ids[len(ids)-n:]
	}
	return ids
}

func formatCommandResult(c domain.Command) string {
	var b strings.Builder
	fmt.Fprintf(&b, "exit=%d duration=%s\n", c.ExitCode, c.Duration.Round(time.Millisecond))
	if c.Stdout != "" {
		b.WriteString("--- stdout ---\n")
		b.WriteString(clip(c.Stdout, 12000))
		b.WriteByte('\n')
	}
	if c.Stderr != "" {
		b.WriteString("--- stderr ---\n")
		b.WriteString(clip(c.Stderr, 4000))
		b.WriteByte('\n')
	}
	if c.Truncated {
		b.WriteString("[output truncated]\n")
	}
	b.WriteString("command_id=" + c.ID)
	return b.String()
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n…[clipped]"
}

func normalizeSeverity(s string) domain.Severity {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return domain.SevCritical
	case "high":
		return domain.SevHigh
	case "medium", "med":
		return domain.SevMedium
	case "low":
		return domain.SevLow
	default:
		return domain.SevInfo
	}
}

func fingerprint(companyID, title string, sev domain.Severity, assetIDs []string) string {
	ids := append([]string{}, assetIDs...)
	sort.Strings(ids)
	h := sha256.Sum256([]byte(companyID + "|" + strings.ToLower(title) + "|" + string(sev) + "|" + strings.Join(ids, ",")))
	return hex.EncodeToString(h[:16])
}
