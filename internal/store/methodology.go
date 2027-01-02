package store

import (
	"context"
	"database/sql"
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
	now := time.Now().UTC()
	c.CreatedAt = now
	c.UpdatedAt = now
	if c.Probability == 0 {
		c.Probability = confidenceToProbability(c.Confidence)
	}
	if c.HypState == "" {
		if c.Confidence == "confirmed" {
			c.HypState = domain.HypConfirmed
		} else {
			c.HypState = domain.HypOpen
		}
	}
	if c.TTLTurns == 0 && c.Confidence != "confirmed" {
		c.TTLTurns = 20
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO conclusions(id,task_id,company_id,phase,statement,confidence,basis,
			probability,hyp_state,ttl_turns,turns_alive,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.TaskID, c.CompanyID, string(c.Phase), c.Statement, c.Confidence, c.Basis,
		c.Probability, string(c.HypState), c.TTLTurns, c.TurnsAlive, c.CreatedAt, c.UpdatedAt)
	return c, err
}

func confidenceToProbability(conf string) float64 {
	switch conf {
	case "confirmed":
		return 0.95
	case "likely":
		return 0.70
	case "tentative":
		return 0.40
	default:
		return 0.50
	}
}

// ListConclusions returns a task's conclusions, oldest first.
const conclusionCols = `id,task_id,company_id,phase,statement,confidence,basis,
	probability,hyp_state,ttl_turns,turns_alive,created_at,updated_at`

func (s *Store) ListConclusions(ctx context.Context, taskID string) ([]domain.Conclusion, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+conclusionCols+` FROM conclusions WHERE task_id=? ORDER BY created_at ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanConclusions(rows)
}

// ListConclusionsForCompany returns every conclusion across a company's tasks,
// newest first — the durable knowledge base for the engagement.
func (s *Store) ListConclusionsForCompany(ctx context.Context, companyID string) ([]domain.Conclusion, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+conclusionCols+` FROM conclusions WHERE company_id=? ORDER BY created_at DESC`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanConclusions(rows)
}

// ListActiveHypotheses returns non-stale, non-disproved conclusions sorted by
// entropy (highest first — P closest to 0.5 comes first, so the planner knows
// which unknowns to investigate next).
func (s *Store) ListActiveHypotheses(ctx context.Context, taskID string) ([]domain.Conclusion, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+conclusionCols+` FROM conclusions
		WHERE task_id=? AND hyp_state NOT IN ('stale','disproved','confirmed')
		ORDER BY ABS(probability - 0.5) ASC, created_at ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanConclusions(rows)
}

// UpdateHypothesis updates a conclusion's belief state and probability.
func (s *Store) UpdateHypothesis(ctx context.Context, id string, prob float64, state domain.HypothesisState, basis string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE conclusions SET probability=?, hyp_state=?, basis=basis||char(10)||?,
			turns_alive=0, updated_at=? WHERE id=?`,
		prob, string(state), basis, time.Now().UTC(), id)
	return err
}

// AgeConclusionTurns increments turns_alive for all active hypotheses in a task
// and marks stale those that exceeded their TTL.
func (s *Store) AgeConclusionTurns(ctx context.Context, taskID string) (staled int64, err error) {
	_, err = s.db.ExecContext(ctx, `
		UPDATE conclusions SET turns_alive = turns_alive + 1, updated_at=?
		WHERE task_id=? AND hyp_state NOT IN ('stale','disproved','confirmed')`,
		time.Now().UTC(), taskID)
	if err != nil {
		return 0, err
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE conclusions SET hyp_state='stale', updated_at=?
		WHERE task_id=? AND ttl_turns > 0 AND turns_alive > ttl_turns
			AND hyp_state NOT IN ('stale','disproved','confirmed')`,
		time.Now().UTC(), taskID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func scanConclusions(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]domain.Conclusion, error) {
	var out []domain.Conclusion
	for rows.Next() {
		var c domain.Conclusion
		var phase, hypState string
		var updatedAt sql.NullTime
		if err := rows.Scan(&c.ID, &c.TaskID, &c.CompanyID, &phase,
			&c.Statement, &c.Confidence, &c.Basis,
			&c.Probability, &hypState, &c.TTLTurns, &c.TurnsAlive,
			&c.CreatedAt, &updatedAt); err != nil {
			return nil, err
		}
		c.Phase = domain.Phase(phase)
		c.HypState = domain.HypothesisState(hypState)
		if updatedAt.Valid {
			c.UpdatedAt = updatedAt.Time
		}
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
