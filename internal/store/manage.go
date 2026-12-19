package store

import "context"

// DeleteTask removes a task and every row that belongs to it (exploration,
// commands, evidence records, coverage, questions, approvals, retests, OOB and
// audit). Evidence blobs on disk are the caller's responsibility (it knows the
// data dir). Runs in a transaction so a task never half-disappears.
func (s *Store) DeleteTask(ctx context.Context, taskID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	stmts := []string{
		`DELETE FROM intents WHERE task_id=?`,
		`DELETE FROM commands WHERE task_id=?`,
		`DELETE FROM evidence WHERE task_id=?`,
		`DELETE FROM approvals WHERE task_id=?`,
		`DELETE FROM coverage_items WHERE task_id=?`,
		`DELETE FROM questions WHERE task_id=?`,
		`DELETE FROM finding_retests WHERE task_id=?`,
		`DELETE FROM oob_interactions WHERE task_id=?`,
		`DELETE FROM oob_tokens WHERE task_id=?`,
		`DELETE FROM phase_transitions WHERE task_id=?`,
		`DELETE FROM conclusions WHERE task_id=?`,
		`DELETE FROM audit_events WHERE task_id=?`,
		`DELETE FROM findings WHERE task_id=?`,
		`DELETE FROM tasks WHERE id=?`,
	}
	for _, q := range stmts {
		if _, err := tx.ExecContext(ctx, q, taskID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteCompany removes an engagement and everything under it: its tasks (and
// all their rows), scope rules, assets, asset edges, findings and audit trail.
// Evidence blobs on disk are the caller's responsibility.
func (s *Store) DeleteCompany(ctx context.Context, companyID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	// Task-scoped tables: delete rows for any task belonging to this company.
	sub := `(SELECT id FROM tasks WHERE company_id=?)`
	taskScoped := []string{
		`DELETE FROM intents WHERE task_id IN ` + sub,
		`DELETE FROM commands WHERE task_id IN ` + sub,
		`DELETE FROM evidence WHERE task_id IN ` + sub,
		`DELETE FROM approvals WHERE task_id IN ` + sub,
		`DELETE FROM coverage_items WHERE task_id IN ` + sub,
		`DELETE FROM questions WHERE task_id IN ` + sub,
		`DELETE FROM finding_retests WHERE task_id IN ` + sub,
		`DELETE FROM oob_interactions WHERE task_id IN ` + sub,
		`DELETE FROM phase_transitions WHERE task_id IN ` + sub,
		`DELETE FROM conclusions WHERE task_id IN ` + sub,
	}
	for _, q := range taskScoped {
		if _, err := tx.ExecContext(ctx, q, companyID); err != nil {
			return err
		}
	}
	// Company-scoped tables (direct company_id column) + the tasks themselves.
	companyScoped := []string{
		`DELETE FROM oob_tokens WHERE company_id=?`,
		`DELETE FROM audit_events WHERE company_id=?`,
		`DELETE FROM findings WHERE company_id=?`,
		`DELETE FROM asset_edges WHERE company_id=?`,
		`DELETE FROM assets WHERE company_id=?`,
		`DELETE FROM scope_rules WHERE company_id=?`,
		`DELETE FROM tasks WHERE company_id=?`,
		`DELETE FROM companies WHERE id=?`,
	}
	for _, q := range companyScoped {
		if _, err := tx.ExecContext(ctx, q, companyID); err != nil {
			return err
		}
	}
	return tx.Commit()
}
