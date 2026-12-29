package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
)

// ---------------------------------------------------------------------------
// Tasks
// ---------------------------------------------------------------------------

func (s *Store) CreateTask(ctx context.Context, t domain.Task) (domain.Task, error) {
	now := time.Now().UTC()
	if t.ID == "" {
		t.ID = newID()
	}
	if t.State == "" {
		t.State = domain.TaskPending
	}
	t.CreatedAt, t.UpdatedAt = now, now
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO tasks(id,company_id,goal,state,llm_profile,skills,budget,spent,auto_approve,agent_profile,phase,source_dir,skip_scope_precheck,error,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.ID, t.CompanyID, t.Goal, t.State, t.LLMProfile, mustJSON(t.Skills),
		mustJSON(t.Budget), mustJSON(t.Spent), boolToInt(t.AutoApprove), t.AgentProfile, string(t.Phase), t.SourceDir, boolToInt(t.SkipScopePrecheck), t.Error, t.CreatedAt, t.UpdatedAt)
	return t, err
}

func scanTask(sc interface{ Scan(...any) error }) (domain.Task, error) {
	var t domain.Task
	var skills, budget, spent, phase string
	var autoApprove, skipScope int
	var foothold sql.NullTime
	err := sc.Scan(&t.ID, &t.CompanyID, &t.Goal, &t.State, &t.LLMProfile, &skills,
		&budget, &spent, &autoApprove, &t.AgentProfile, &phase, &t.SourceDir, &skipScope, &foothold, &t.Error, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return t, err
	}
	fromJSON(skills, &t.Skills)
	fromJSON(budget, &t.Budget)
	fromJSON(spent, &t.Spent)
	t.AutoApprove = autoApprove != 0
	t.SkipScopePrecheck = skipScope != 0
	if foothold.Valid {
		t.FootholdAt = foothold.Time
	}
	t.Phase = domain.Phase(phase)
	return t, nil
}

// SetTaskFoothold records the foothold time once (first write wins), so
// time-to-foothold is measured from task start to the first real access.
func (s *Store) SetTaskFoothold(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE tasks SET foothold_at=? WHERE id=? AND foothold_at IS NULL`,
		time.Now().UTC(), id)
	return err
}

const taskCols = `id,company_id,goal,state,llm_profile,skills,budget,spent,auto_approve,agent_profile,phase,source_dir,skip_scope_precheck,foothold_at,error,created_at,updated_at`

// SetTaskPhase updates a task's methodology phase.
func (s *Store) SetTaskPhase(ctx context.Context, id string, phase domain.Phase) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE tasks SET phase=?, updated_at=? WHERE id=?`,
		string(phase), time.Now().UTC(), id)
	return err
}

// SetTaskAutoApprove toggles a task's auto-approve flag.
func (s *Store) SetTaskAutoApprove(ctx context.Context, id string, on bool) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE tasks SET auto_approve=?, updated_at=? WHERE id=?`,
		boolToInt(on), time.Now().UTC(), id)
	return err
}

// GetTaskState reads just the task's current state. The running loop polls this
// each turn so an operator pause/cancel stops it cooperatively.
func (s *Store) GetTaskState(ctx context.Context, id string) (domain.TaskState, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT state FROM tasks WHERE id=?`, id).Scan(&v)
	return domain.TaskState(v), err
}

// GetTaskAutoApprove reads just the auto-approve flag. A running agent calls this
// at decision time so toggling auto-approve mid-run takes effect on the very next
// tool call, without waiting for a resume to reload the whole task.
func (s *Store) GetTaskAutoApprove(ctx context.Context, id string) (bool, error) {
	var v int
	err := s.db.QueryRowContext(ctx, `SELECT auto_approve FROM tasks WHERE id=?`, id).Scan(&v)
	return v != 0, err
}

func (s *Store) GetTask(ctx context.Context, id string) (domain.Task, error) {
	return scanTask(s.db.QueryRowContext(ctx,
		`SELECT `+taskCols+` FROM tasks WHERE id=?`, id))
}

func (s *Store) ListTasks(ctx context.Context, companyID string) ([]domain.Task, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+taskCols+` FROM tasks WHERE (?='' OR company_id=?) ORDER BY created_at DESC`,
		companyID, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Task
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// UpdateTaskState sets a task's state (and optional error), refreshing updated_at.
func (s *Store) UpdateTaskState(ctx context.Context, id string, state domain.TaskState, errMsg string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE tasks SET state=?, error=?, updated_at=? WHERE id=?`,
		state, errMsg, time.Now().UTC(), id)
	return err
}

// UpdateTaskSpent persists budget consumption.
func (s *Store) UpdateTaskSpent(ctx context.Context, id string, spent domain.Budget) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE tasks SET spent=?, updated_at=? WHERE id=?`,
		mustJSON(spent), time.Now().UTC(), id)
	return err
}

// ---------------------------------------------------------------------------
// Intents (exploration graph)
// ---------------------------------------------------------------------------

func (s *Store) CreateIntent(ctx context.Context, in domain.Intent) (domain.Intent, error) {
	now := time.Now().UTC()
	if in.ID == "" {
		in.ID = newID()
	}
	if in.State == "" {
		in.State = domain.IntentProposed
	}
	in.CreatedAt, in.UpdatedAt = now, now
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO intents(id,task_id,parent_id,summary,rationale,state,result,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?)`,
		in.ID, in.TaskID, in.ParentID, in.Summary, in.Rationale, in.State, in.Result, in.CreatedAt, in.UpdatedAt)
	return in, err
}

func (s *Store) UpdateIntent(ctx context.Context, id string, state domain.IntentState, result string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE intents SET state=?, result=?, updated_at=? WHERE id=?`,
		state, result, time.Now().UTC(), id)
	return err
}

func (s *Store) ListIntents(ctx context.Context, taskID string) ([]domain.Intent, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id,task_id,parent_id,summary,rationale,state,result,created_at,updated_at
		FROM intents WHERE task_id=? ORDER BY created_at`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Intent
	for rows.Next() {
		var in domain.Intent
		if err := rows.Scan(&in.ID, &in.TaskID, &in.ParentID, &in.Summary, &in.Rationale, &in.State, &in.Result, &in.CreatedAt, &in.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

// ---------------------------------------------------------------------------
// Commands (evidence)
// ---------------------------------------------------------------------------

func (s *Store) RecordCommand(ctx context.Context, c domain.Command) (domain.Command, error) {
	if c.ID == "" {
		c.ID = newID()
	}
	if c.StartedAt.IsZero() {
		c.StartedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO commands(id,task_id,intent_id,argv,exit_code,stdout,stderr,duration_ms,truncated,started_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.TaskID, c.IntentID, mustJSON(c.Argv), c.ExitCode, c.Stdout, c.Stderr,
		c.Duration.Milliseconds(), boolToInt(c.Truncated), c.StartedAt)
	return c, err
}

func (s *Store) ListCommands(ctx context.Context, taskID string) ([]domain.Command, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id,task_id,intent_id,argv,exit_code,stdout,stderr,duration_ms,truncated,started_at
		FROM commands WHERE task_id=? ORDER BY started_at`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Command
	for rows.Next() {
		var c domain.Command
		var argv string
		var durMS int64
		var trunc int
		if err := rows.Scan(&c.ID, &c.TaskID, &c.IntentID, &argv, &c.ExitCode, &c.Stdout, &c.Stderr, &durMS, &trunc, &c.StartedAt); err != nil {
			return nil, err
		}
		fromJSON(argv, &c.Argv)
		c.Duration = time.Duration(durMS) * time.Millisecond
		c.Truncated = trunc != 0
		out = append(out, c)
	}
	return out, rows.Err()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ---------------------------------------------------------------------------
// Findings
// ---------------------------------------------------------------------------

// UpsertFinding inserts a finding or, when one with the same (company,
// fingerprint) exists, refreshes it. This deduplicates equivalent findings
// across retests.
func (s *Store) UpsertFinding(ctx context.Context, f domain.Finding) (domain.Finding, error) {
	now := time.Now().UTC()
	if f.ID == "" {
		f.ID = newID()
	}
	if f.State == "" {
		f.State = domain.FindingProposed
	}
	if f.Kind == "" {
		f.Kind = domain.FindingDAST
	}
	f.CreatedAt, f.UpdatedAt = now, now
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO findings(id,company_id,task_id,title,severity,state,kind,summary,evidence,effect,verify_cmd,fingerprint,asset_ids,command_ids,evidence_ids,created_at,updated_at,cvss,remediation,validates)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(company_id,fingerprint) DO UPDATE SET
			title=excluded.title, severity=excluded.severity, kind=excluded.kind, summary=excluded.summary,
			evidence=excluded.evidence, effect=excluded.effect, verify_cmd=excluded.verify_cmd, asset_ids=excluded.asset_ids,
			command_ids=excluded.command_ids, evidence_ids=excluded.evidence_ids,
			cvss=excluded.cvss, remediation=excluded.remediation, validates=excluded.validates,
			updated_at=excluded.updated_at`,
		f.ID, f.CompanyID, f.TaskID, f.Title, f.Severity, f.State, string(f.Kind), f.Summary, f.Evidence, f.Effect, f.VerifyCmd,
		f.Fingerprint, mustJSON(f.AssetIDs), mustJSON(f.CommandIDs), mustJSON(f.EvidenceIDs), f.CreatedAt, f.UpdatedAt, f.CVSS, f.Remediation, f.Validates)
	if err != nil {
		return domain.Finding{}, err
	}
	return s.getFindingByFingerprint(ctx, f.CompanyID, f.Fingerprint)
}

func (s *Store) getFindingByFingerprint(ctx context.Context, companyID, fp string) (domain.Finding, error) {
	return scanFinding(s.db.QueryRowContext(ctx,
		`SELECT `+findingCols+` FROM findings WHERE company_id=? AND fingerprint=?`, companyID, fp))
}

const findingCols = `id,company_id,task_id,title,severity,state,kind,summary,evidence,effect,verify_cmd,fingerprint,asset_ids,command_ids,evidence_ids,created_at,updated_at,cvss,remediation,validates`

func scanFinding(sc interface{ Scan(...any) error }) (domain.Finding, error) {
	var f domain.Finding
	var assetIDs, cmdIDs, evIDs, kind string
	err := sc.Scan(&f.ID, &f.CompanyID, &f.TaskID, &f.Title, &f.Severity, &f.State, &kind,
		&f.Summary, &f.Evidence, &f.Effect, &f.VerifyCmd, &f.Fingerprint, &assetIDs, &cmdIDs, &evIDs, &f.CreatedAt, &f.UpdatedAt,
		&f.CVSS, &f.Remediation, &f.Validates)
	if err != nil {
		return f, err
	}
	f.Kind = domain.FindingKind(kind)
	if f.Kind == "" {
		f.Kind = domain.FindingDAST
	}
	fromJSON(assetIDs, &f.AssetIDs)
	fromJSON(cmdIDs, &f.CommandIDs)
	fromJSON(evIDs, &f.EvidenceIDs)
	return f, nil
}

func (s *Store) ListFindings(ctx context.Context, companyID string) ([]domain.Finding, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+findingCols+` FROM findings WHERE (?='' OR company_id=?) ORDER BY created_at DESC`,
		companyID, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Finding
	for rows.Next() {
		f, err := scanFinding(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// GetFinding loads one finding by id.
func (s *Store) GetFinding(ctx context.Context, id string) (domain.Finding, error) {
	return scanFinding(s.db.QueryRowContext(ctx,
		`SELECT `+findingCols+` FROM findings WHERE id=?`, id))
}

func (s *Store) SetFindingState(ctx context.Context, id string, state domain.FindingState) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE findings SET state=?, updated_at=? WHERE id=?`, state, time.Now().UTC(), id)
	return err
}

// ---------------------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------------------

func (s *Store) CreateApproval(ctx context.Context, a domain.Approval) (domain.Approval, error) {
	if a.ID == "" {
		a.ID = newID()
	}
	if a.State == "" {
		a.State = domain.ApprovalPending
	}
	a.CreatedAt = time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO approvals(id,task_id,intent_id,reason,argv,state,decided_by,created_at,decided_at)
		VALUES(?,?,?,?,?,?,?,?,?)`,
		a.ID, a.TaskID, a.IntentID, a.Reason, mustJSON(a.Argv), a.State, a.DecidedBy, a.CreatedAt, nullTime(a.DecidedAt))
	return a, err
}

func (s *Store) GetApproval(ctx context.Context, id string) (domain.Approval, error) {
	return scanApproval(s.db.QueryRowContext(ctx,
		`SELECT `+approvalCols+` FROM approvals WHERE id=?`, id))
}

const approvalCols = `id,task_id,intent_id,reason,argv,state,decided_by,created_at,decided_at`

func scanApproval(sc interface{ Scan(...any) error }) (domain.Approval, error) {
	var a domain.Approval
	var argv string
	var decidedAt sql.NullTime
	err := sc.Scan(&a.ID, &a.TaskID, &a.IntentID, &a.Reason, &argv, &a.State, &a.DecidedBy, &a.CreatedAt, &decidedAt)
	if err != nil {
		return a, err
	}
	fromJSON(argv, &a.Argv)
	if decidedAt.Valid {
		t := decidedAt.Time
		a.DecidedAt = &t
	}
	return a, nil
}

func (s *Store) ListApprovals(ctx context.Context, taskID string, onlyPending bool) ([]domain.Approval, error) {
	q := `SELECT ` + approvalCols + ` FROM approvals WHERE (?='' OR task_id=?)`
	if onlyPending {
		q += ` AND state='pending'`
	}
	q += ` ORDER BY created_at DESC`
	rows, err := s.db.QueryContext(ctx, q, taskID, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Approval
	for rows.Next() {
		a, err := scanApproval(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DecideApproval resolves a pending approval. It is a no-op (returns the row)
// if the approval is already decided.
func (s *Store) DecideApproval(ctx context.Context, id string, approved bool, by string) (domain.Approval, error) {
	state := domain.ApprovalDenied
	if approved {
		state = domain.ApprovalApproved
	}
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx,
		`UPDATE approvals SET state=?, decided_by=?, decided_at=? WHERE id=? AND state='pending'`,
		state, by, now, id)
	if err != nil {
		return domain.Approval{}, err
	}
	return s.GetApproval(ctx, id)
}

func nullTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return *t
}

// MarkSASTValidated marks the SAST finding(s) for a sink ("<file>:<line>") as
// confirmed, recording which DAST finding proved them. The SAST fingerprint is
// "sast:<rule>:<file>:<line>", so matching the "<file>:<line>" suffix links them.
// Returns how many SAST findings were confirmed.
func (s *Store) MarkSASTValidated(ctx context.Context, companyID, sinkKey, byDASTID string) (int, error) {
	if sinkKey == "" {
		return 0, nil
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE findings SET state=?, validates=?, updated_at=?
		WHERE company_id=? AND kind='sast' AND fingerprint LIKE '%' || ?`,
		string(domain.FindingConfirmed), "dast:"+byDASTID, time.Now().UTC(), companyID, sinkKey)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// GetFindingByFingerprintExport exposes the fingerprint lookup for tests.
func (s *Store) GetFindingByFingerprintExport(ctx context.Context, companyID, fp string) (domain.Finding, error) {
	return s.getFindingByFingerprint(ctx, companyID, fp)
}
