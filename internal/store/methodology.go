package store

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/fernandocadena/huitz/internal/domain"
)

// AddPhaseTransition records the agent advancing from one methodology phase to
// the next, with its reasoning and plan — an edge in the decision graph.
func (s *Store) AddPhaseTransition(ctx context.Context, t domain.PhaseTransition) (domain.PhaseTransition, error) {
	if t.ID == "" {
		t.ID = uuid.NewString()
	}
	t.CreatedAt = time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO phase_transitions(id,task_id,from_phase,to_phase,rationale,plan,created_at)
		VALUES(?,?,?,?,?,?,?)`,
		t.ID, t.TaskID, string(t.From), string(t.To), t.Rationale, t.Plan, t.CreatedAt)
	return t, err
}

// ListPhaseTransitions returns a task's phase transitions, oldest first.
func (s *Store) ListPhaseTransitions(ctx context.Context, taskID string) ([]domain.PhaseTransition, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id,task_id,from_phase,to_phase,rationale,plan,created_at
		FROM phase_transitions WHERE task_id=? ORDER BY created_at ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.PhaseTransition
	for rows.Next() {
		var t domain.PhaseTransition
		var from, to string
		if err := rows.Scan(&t.ID, &t.TaskID, &from, &to, &t.Rationale, &t.Plan, &t.CreatedAt); err != nil {
			return nil, err
		}
		t.From, t.To = domain.Phase(from), domain.Phase(to)
		out = append(out, t)
	}
	return out, rows.Err()
}

// AddConclusion saves a validated "truth" the agent derived from gathered info.
func (s *Store) AddConclusion(ctx context.Context, c domain.Conclusion) (domain.Conclusion, error) {
	if c.ID == "" {
		c.ID = uuid.NewString()
	}
	c.CreatedAt = time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO conclusions(id,task_id,company_id,phase,statement,confidence,basis,created_at)
		VALUES(?,?,?,?,?,?,?,?)`,
		c.ID, c.TaskID, c.CompanyID, string(c.Phase), c.Statement, c.Confidence, c.Basis, c.CreatedAt)
	return c, err
}

// ListConclusions returns a task's conclusions, oldest first.
func (s *Store) ListConclusions(ctx context.Context, taskID string) ([]domain.Conclusion, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id,task_id,company_id,phase,statement,confidence,basis,created_at
		FROM conclusions WHERE task_id=? ORDER BY created_at ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanConclusions(rows)
}

// ListConclusionsForCompany returns every conclusion across a company's tasks,
// newest first — the durable knowledge base for the engagement.
func (s *Store) ListConclusionsForCompany(ctx context.Context, companyID string) ([]domain.Conclusion, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id,task_id,company_id,phase,statement,confidence,basis,created_at
		FROM conclusions WHERE company_id=? ORDER BY created_at DESC`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanConclusions(rows)
}

func scanConclusions(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]domain.Conclusion, error) {
	var out []domain.Conclusion
	for rows.Next() {
		var c domain.Conclusion
		var phase string
		if err := rows.Scan(&c.ID, &c.TaskID, &c.CompanyID, &phase, &c.Statement, &c.Confidence, &c.Basis, &c.CreatedAt); err != nil {
			return nil, err
		}
		c.Phase = domain.Phase(phase)
		out = append(out, c)
	}
	return out, rows.Err()
}

// HasConclusion reports whether a conclusion with this exact statement already
// exists for the task — so auto-detectors can record a fact once without spamming
// duplicates on every ingested command.
func (s *Store) HasConclusion(ctx context.Context, taskID, statement string) (bool, error) {
	var n int
	err := s.db.QueryRowContext(ctx,
		`SELECT COUNT(1) FROM conclusions WHERE task_id=? AND statement=?`, taskID, statement).Scan(&n)
	return n > 0, err
}
