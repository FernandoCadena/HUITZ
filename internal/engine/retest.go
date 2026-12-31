package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/guard"
	"github.com/fernandocadena/huitz/internal/llm"
	"github.com/fernandocadena/huitz/internal/sandbox"
	"github.com/fernandocadena/huitz/internal/scope"
)

// (helpers clip/firstLine are defined at the end of this file)

// Retest re-verifies a finding: it re-runs the commands that originally proved
// it, under the same scope + guard + sandbox + egress capture, then judges
// whether the issue still reproduces. Each retest keeps its own receipts (fresh
// commands + captured evidence) and updates the finding's state.
//
// Only commands the guard currently allows (or blessed prefixes) are re-run;
// anything that would need a fresh approval is skipped and noted, so a retest
// never silently escalates. With no safely re-runnable command, the retest is
// inconclusive.
func (e *Engine) Retest(ctx context.Context, findingID, by string) (domain.Retest, error) {
	f, err := e.Store.GetFinding(ctx, findingID)
	if err != nil {
		return domain.Retest{}, fmt.Errorf("load finding: %w", err)
	}
	task, err := e.Store.GetTask(ctx, f.TaskID)
	if err != nil {
		return domain.Retest{}, fmt.Errorf("load task: %w", err)
	}

	rt, err := e.Store.CreateRetest(ctx, domain.Retest{FindingID: f.ID, TaskID: f.TaskID, By: by})
	if err != nil {
		return domain.Retest{}, err
	}
	e.audit(ctx, task, "retest.started", f.Title, map[string]string{"finding_id": f.ID, "retest_id": rt.ID})

	// Compile scope so re-runs stay in charter.
	rules, err := e.Store.ListScopeRules(ctx, task.CompanyID)
	if err != nil {
		return e.failRetest(ctx, task, rt, "scope: "+err.Error())
	}
	policy, err := scope.CompileOpts(rules, nil, e.Cfg.ReconHosts, e.Cfg.AllowPrivateRanges)
	if err != nil || policy.Empty() {
		return e.failRetest(ctx, task, rt, "no usable scope for retest")
	}

	// Gather the commands that originally proved the finding.
	cmds, err := e.commandsForFinding(ctx, f)
	if err != nil {
		return e.failRetest(ctx, task, rt, err.Error())
	}
	if len(cmds) == 0 {
		rt.Outcome = domain.RetestInconclusive
		rt.Note = "finding has no bound commands to re-run"
		_ = e.Store.FinishRetest(ctx, rt)
		e.audit(ctx, task, "retest.inconclusive", rt.Note, map[string]string{"retest_id": rt.ID})
		return rt, nil
	}

	// Bring up a fresh per-task egress proxy so re-runs are captured as new
	// evidence, exactly like a live run.
	extraEnv, stopEgress := e.startEgress(ctx, task, policy)
	defer stopEgress()
	runner := e.Runner(policy, extraEnv)

	evBefore, _ := e.Store.ListEvidence(ctx, task.ID)
	seenEv := map[string]bool{}
	for _, ev := range evBefore {
		seenEv[ev.ID] = true
	}

	var freshCmds []domain.Command
	var skipped []string
	for _, c := range cmds {
		if len(c.Argv) == 0 {
			continue
		}
		dec := e.Guard.Evaluate(c.Argv)
		if dec.Verdict != guard.Allow {
			skipped = append(skipped, strings.Join(c.Argv, " ")+" ("+dec.Verdict.String()+")")
			continue
		}
		res, rerr := runner.Run(ctx, sandbox.Request{TaskID: task.ID, Argv: c.Argv})
		if rerr != nil {
			skipped = append(skipped, strings.Join(c.Argv, " ")+" (sandbox error)")
			continue
		}
		if res.Refused != "" {
			skipped = append(skipped, strings.Join(c.Argv, " ")+" (refused: "+res.Refused+")")
			continue
		}
		rc, _ := e.Store.RecordCommand(ctx, res.Command)
		freshCmds = append(freshCmds, rc)
		e.audit(ctx, task, "retest.run", strings.Join(c.Argv, " "),
			map[string]string{"retest_id": rt.ID, "command_id": rc.ID, "exit": fmt.Sprint(rc.ExitCode)})
	}

	// Collect the evidence captured during this retest.
	evAfter, _ := e.Store.ListEvidence(ctx, task.ID)
	for _, ev := range evAfter {
		if !seenEv[ev.ID] {
			rt.EvidenceIDs = append(rt.EvidenceIDs, ev.ID)
		}
	}
	for _, c := range freshCmds {
		rt.CommandIDs = append(rt.CommandIDs, c.ID)
	}

	if len(freshCmds) == 0 {
		rt.Outcome = domain.RetestInconclusive
		rt.Note = "no command was safely re-runnable; skipped: " + strings.Join(skipped, "; ")
		_ = e.Store.FinishRetest(ctx, rt)
		e.audit(ctx, task, "retest.inconclusive", rt.Note, map[string]string{"retest_id": rt.ID})
		return rt, nil
	}

	// Mark the finding as retesting while we judge.
	_ = e.Store.SetFindingState(ctx, f.ID, domain.FindingRetesting)

	outcome, note := e.judgeRetest(ctx, task, f, freshCmds)
	if len(skipped) > 0 {
		note = strings.TrimSpace(note + " (skipped: " + strings.Join(skipped, "; ") + ")")
	}
	rt.Outcome = outcome
	rt.Note = note
	if err := e.Store.FinishRetest(ctx, rt); err != nil {
		return rt, err
	}

	// Reflect the verdict in the finding's state.
	switch outcome {
	case domain.RetestReproduced:
		_ = e.Store.SetFindingState(ctx, f.ID, domain.FindingConfirmed)
	case domain.RetestFixed:
		_ = e.Store.SetFindingState(ctx, f.ID, domain.FindingResolved)
	default:
		_ = e.Store.SetFindingState(ctx, f.ID, f.State) // restore prior state
	}
	e.audit(ctx, task, "retest."+string(outcome), note, map[string]string{"finding_id": f.ID, "retest_id": rt.ID})
	return rt, nil
}

func (e *Engine) failRetest(ctx context.Context, task domain.Task, rt domain.Retest, msg string) (domain.Retest, error) {
	rt.Outcome = domain.RetestError
	rt.Note = msg
	_ = e.Store.FinishRetest(ctx, rt)
	e.audit(ctx, task, "retest.error", msg, map[string]string{"retest_id": rt.ID})
	return rt, nil
}

// commandsForFinding resolves the finding's bound command ids to the stored
// commands (preserving their original order within the task).
func (e *Engine) commandsForFinding(ctx context.Context, f domain.Finding) ([]domain.Command, error) {
	if len(f.CommandIDs) == 0 {
		return nil, nil
	}
	all, err := e.Store.ListCommands(ctx, f.TaskID)
	if err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, id := range f.CommandIDs {
		want[id] = true
	}
	var out []domain.Command
	for _, c := range all {
		if want[c.ID] {
			out = append(out, c)
		}
	}
	return out, nil
}

// judgeRetest asks the task's LLM whether the issue still reproduces, given the
// original finding and the fresh command outputs. With no provider configured,
// it falls back to inconclusive rather than guessing.
func (e *Engine) judgeRetest(ctx context.Context, task domain.Task, f domain.Finding, fresh []domain.Command) (domain.RetestOutcome, string) {
	provider, pname, _, err := e.providerFor(ctx, "judge", task.LLMProfile)
	if err != nil {
		return domain.RetestInconclusive, "no LLM judge available; fresh evidence captured for manual review"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Original finding: %s [%s]\n%s\n\n", f.Title, f.Severity, f.Summary)
	if f.Evidence != "" {
		fmt.Fprintf(&b, "Original evidence:\n%s\n\n", clip(f.Evidence, 2000))
	}
	b.WriteString("Fresh re-run output:\n")
	for _, c := range fresh {
		fmt.Fprintf(&b, "$ %s (exit %d)\n%s\n%s\n", strings.Join(c.Argv, " "), c.ExitCode, clip(c.Stdout, 2000), clip(c.Stderr, 500))
	}
	b.WriteString("\nDoes the issue STILL reproduce? Answer with exactly one word on the first line: " +
		"REPRODUCED, FIXED, or INCONCLUSIVE. Then one short sentence of justification.")

	resp, err := provider.Chat(ctx, llm.Request{
		System:    "You are a precise penetration-test verifier. Judge only from the evidence shown. Do not speculate.",
		Messages:  []llm.Message{{Role: llm.RoleUser, Content: b.String()}},
		MaxTokens: 300,
	})
	if err != nil {
		e.reportLLM(pname, false)
		return domain.RetestInconclusive, "LLM judge error: " + err.Error()
	}
	e.reportLLM(pname, true)
	text := strings.TrimSpace(resp.Text)
	head := strings.ToUpper(strings.TrimSpace(firstLine(text)))
	switch {
	case strings.HasPrefix(head, "REPRODUCED"):
		return domain.RetestReproduced, text
	case strings.HasPrefix(head, "FIXED"):
		return domain.RetestFixed, text
	default:
		return domain.RetestInconclusive, text
	}
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
