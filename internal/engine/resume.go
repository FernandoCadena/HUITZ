package engine

import (
	"context"
	"fmt"
	"strings"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/sandbox"
	"github.com/fernandocadena/huitz/internal/scope"
)

// Decide resolves a pending approval. On approval the blessed command is
// executed immediately (recorded as a command and audited) and the task is
// resumed by a fresh Run, which re-plans with the new evidence. On denial the
// approval is closed and the task resumes without it. Resume is driven
// synchronously here; a caller that wants it in the background runs it in a
// goroutine.
func (e *Engine) Decide(ctx context.Context, approvalID string, approved bool, by string, enabledSkills []string) error {
	appr, err := e.Store.GetApproval(ctx, approvalID)
	if err != nil {
		return fmt.Errorf("load approval: %w", err)
	}
	if appr.State != domain.ApprovalPending {
		return fmt.Errorf("approval %s already %s", approvalID, appr.State)
	}
	appr, err = e.Store.DecideApproval(ctx, approvalID, approved, by)
	if err != nil {
		return err
	}
	task, err := e.Store.GetTask(ctx, appr.TaskID)
	if err != nil {
		return err
	}

	if approved {
		// Build the scope policy and execute the blessed command now.
		rules, _ := e.Store.ListScopeRules(ctx, task.CompanyID)
		policy, perr := scope.Compile(rules, nil)
		if perr != nil {
			return perr
		}
		extraEnv, stopEgress := e.startEgress(ctx, task, policy)
		runner := e.Runner(policy, extraEnv)
		res, rerr := runner.Run(ctx, sandbox.Request{TaskID: task.ID, IntentID: appr.IntentID, Argv: appr.Argv})
		stopEgress()
		if rerr != nil {
			e.audit(ctx, task, "approval.exec_error", rerr.Error(), map[string]string{"approval_id": appr.ID})
		} else {
			cmd, _ := e.Store.RecordCommand(ctx, res.Command)
			task.Spent.ToolCalls++
			_ = e.Store.UpdateTaskSpent(ctx, task.ID, task.Spent)
			e.audit(ctx, task, "approval.approved", strings.Join(appr.Argv, " "),
				map[string]string{"approval_id": appr.ID, "command_id": cmd.ID, "by": by, "exit": fmt.Sprint(cmd.ExitCode)})
			if len(appr.Argv) > 0 {
				_ = e.ingestCommand(ctx, task.CompanyID, task.ID, policy, baseExe(appr.Argv[0]), cmd)
			}
		}
	} else {
		e.audit(ctx, task, "approval.denied", strings.Join(appr.Argv, " "),
			map[string]string{"approval_id": appr.ID, "by": by})
	}

	// If other approvals are still pending, stay blocked.
	pending, _ := e.Store.ListApprovals(ctx, task.ID, true)
	if len(pending) > 0 {
		return nil
	}
	// Resume the loop.
	return e.Run(ctx, task.ID, enabledSkills)
}
