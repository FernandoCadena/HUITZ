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
		policy, perr := scope.CompileOpts(rules, nil, e.Cfg.ReconHosts, e.Cfg.AllowPrivateRanges)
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
				_ = e.ingestCommand(ctx, task.CompanyID, task.ID, task.Phase, policy, baseExe(appr.Argv[0]), cmd)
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
	// A question awaiting an answer also keeps the task paused.
	if pq, _ := e.Store.ListQuestions(ctx, task.ID, true); len(pq) > 0 {
		return nil
	}
	// Resume the loop.
	return e.Run(ctx, task.ID, enabledSkills)
}

// AnswerQuestion records the operator's answer to a side-question and resumes
// the task (unless other approvals/questions are still pending). The answer is
// surfaced to the agent through the resumed run's context.
func (e *Engine) AnswerQuestion(ctx context.Context, questionID, answer, by string, enabledSkills []string) error {
	q, err := e.Store.GetQuestion(ctx, questionID)
	if err != nil {
		return fmt.Errorf("load question: %w", err)
	}
	if q.State != domain.QuestionPending {
		return fmt.Errorf("question %s already %s", questionID, q.State)
	}
	q, err = e.Store.AnswerQuestion(ctx, questionID, answer, by)
	if err != nil {
		return err
	}
	task, err := e.Store.GetTask(ctx, q.TaskID)
	if err != nil {
		return err
	}
	e.audit(ctx, task, "question.answered", q.Prompt, map[string]string{"question_id": q.ID, "by": by})

	// Stay paused while anything else is outstanding.
	if pending, _ := e.Store.ListApprovals(ctx, task.ID, true); len(pending) > 0 {
		return nil
	}
	if pq, _ := e.Store.ListQuestions(ctx, task.ID, true); len(pq) > 0 {
		return nil
	}
	return e.Run(ctx, task.ID, enabledSkills)
}

// ApproveAllForTask approves every pending approval of a task, in order. Decide
// executes each blessed command; the final one (once nothing is pending) resumes
// the run. Returns the number approved.
func (e *Engine) ApproveAllForTask(ctx context.Context, taskID, by string, enabledSkills []string) (int, error) {
	pending, err := e.Store.ListApprovals(ctx, taskID, true)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, ap := range pending {
		if derr := e.Decide(ctx, ap.ID, true, by, enabledSkills); derr != nil {
			return n, derr
		}
		n++
	}
	return n, nil
}

// ApproveAllPending approves every pending approval across all tasks, grouped by
// task so each run resumes once its queue is cleared. Returns the number approved.
func (e *Engine) ApproveAllPending(ctx context.Context, by string) (int, error) {
	pending, err := e.Store.ListApprovals(ctx, "", true)
	if err != nil {
		return 0, err
	}
	// Collect distinct task IDs (preserve first-seen order).
	seen := map[string]bool{}
	var taskIDs []string
	for _, ap := range pending {
		if !seen[ap.TaskID] {
			seen[ap.TaskID] = true
			taskIDs = append(taskIDs, ap.TaskID)
		}
	}
	total := 0
	for _, tid := range taskIDs {
		t, terr := e.Store.GetTask(ctx, tid)
		if terr != nil {
			continue
		}
		n, aerr := e.ApproveAllForTask(ctx, tid, by, t.Skills)
		total += n
		if aerr != nil {
			return total, aerr
		}
	}
	return total, nil
}
