package engine

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/fernandocadena/huitz/internal/domain"
)

// CancelTask marks a running or blocked task as canceled and tears down its
// persistent session (session mode). It does not delete anything.
func (e *Engine) CancelTask(ctx context.Context, taskID string) error {
	t, err := e.Store.GetTask(ctx, taskID)
	if err != nil {
		return err
	}
	if t.State == domain.TaskRunning || t.State == domain.TaskBlocked || t.State == domain.TaskPending {
		if err := e.Store.UpdateTaskState(ctx, taskID, domain.TaskCanceled, "canceled by operator"); err != nil {
			return err
		}
		e.audit(ctx, t, "task.canceled", "canceled by operator", nil)
	}
	if e.Sessions != nil {
		e.Sessions.CloseTask(taskID)
	}
	return nil
}

// DeleteTask removes a task and all its rows, its evidence blobs and its sandbox
// working directory, and closes any live session.
func (e *Engine) DeleteTask(ctx context.Context, taskID string) error {
	if e.Sessions != nil {
		e.Sessions.CloseTask(taskID)
	}
	if err := e.Store.DeleteTask(ctx, taskID); err != nil {
		return err
	}
	e.removeTaskArtifacts(taskID)
	return nil
}

// DeleteCompany removes an engagement and everything under it, including the
// on-disk evidence blobs and working directories of all its tasks.
func (e *Engine) DeleteCompany(ctx context.Context, companyID string) error {
	tasks, _ := e.Store.ListTasks(ctx, companyID)
	for _, t := range tasks {
		if e.Sessions != nil {
			e.Sessions.CloseTask(t.ID)
		}
	}
	if err := e.Store.DeleteCompany(ctx, companyID); err != nil {
		return err
	}
	for _, t := range tasks {
		e.removeTaskArtifacts(t.ID)
	}
	return nil
}

// removeTaskArtifacts best-effort deletes a task's evidence blobs and sandbox
// working directory from disk.
func (e *Engine) removeTaskArtifacts(taskID string) {
	if e.Evidence != nil {
		_ = e.Evidence.RemoveTask(taskID)
	}
	if e.Cfg.DataDir != "" && taskID != "" {
		_ = os.RemoveAll(filepath.Join(e.Cfg.DataDir, "tasks", taskID))
	}
}

// RetryTask re-runs a task that ended (failed/canceled/done). It clears the
// error and resets the spend counters for a fresh budget, then drives the loop
// again; prior intents/commands/findings remain as history. Returns an error if
// the task is still active.
func (e *Engine) RetryTask(ctx context.Context, taskID string, enabledSkills []string) error {
	t, err := e.Store.GetTask(ctx, taskID)
	if err != nil {
		return err
	}
	switch t.State {
	case domain.TaskRunning, domain.TaskPending:
		return fmt.Errorf("task is still %s; cannot retry", t.State)
	}
	t.Spent = domain.Budget{}
	_ = e.Store.UpdateTaskSpent(ctx, taskID, t.Spent)
	_ = e.Store.UpdateTaskState(ctx, taskID, domain.TaskPending, "")
	e.audit(ctx, t, "task.retried", "re-run requested by operator", nil)
	if enabledSkills == nil {
		enabledSkills = t.Skills
	}
	return e.Run(ctx, taskID, enabledSkills)
}
