package store

import (
	"context"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/google/uuid"
)

// AddChainStep appends (or updates, by label) a step of the task's attack chain.
// seq auto-increments per task when not given, so steps keep their order.
func (s *Store) AddChainStep(ctx context.Context, c domain.ChainStep) (domain.ChainStep, error) {
	now := time.Now().UTC()
	if c.ID == "" {
		c.ID = uuid.NewString()
	}
	if c.Status == "" {
		c.Status = domain.ChainPlanned
	}
	if c.Seq == 0 {
		var maxSeq int
		_ = s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq),0) FROM chain_steps WHERE task_id=?`, c.TaskID).Scan(&maxSeq)
		c.Seq = maxSeq + 1
	}
	c.CreatedAt, c.UpdatedAt = now, now
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO chain_steps(id,task_id,company_id,seq,label,status,detail,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT(task_id,label) DO UPDATE SET
			status=excluded.status, detail=excluded.detail, updated_at=excluded.updated_at`,
		c.ID, c.TaskID, c.CompanyID, c.Seq, c.Label, string(c.Status), c.Detail, c.CreatedAt, c.UpdatedAt)
	return c, err
}

const chainCols = `id,task_id,company_id,seq,label,status,detail,created_at,updated_at`

func scanChain(sc interface{ Scan(...any) error }) (domain.ChainStep, error) {
	var c domain.ChainStep
	var status string
	err := sc.Scan(&c.ID, &c.TaskID, &c.CompanyID, &c.Seq, &c.Label, &status, &c.Detail, &c.CreatedAt, &c.UpdatedAt)
	c.Status = domain.ChainStatus(status)
	return c, err
}

// ListChain returns a task's attack-chain steps in order.
func (s *Store) ListChain(ctx context.Context, taskID string) ([]domain.ChainStep, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+chainCols+` FROM chain_steps WHERE task_id=? ORDER BY seq ASC, created_at ASC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ChainStep
	for rows.Next() {
		c, err := scanChain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ListChainByCompany returns all attack-chain steps for an engagement, ordered.
func (s *Store) ListChainByCompany(ctx context.Context, companyID string) ([]domain.ChainStep, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+chainCols+` FROM chain_steps WHERE company_id=? ORDER BY seq ASC, created_at ASC`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ChainStep
	for rows.Next() {
		c, err := scanChain(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
