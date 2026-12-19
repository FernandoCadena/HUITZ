package store

import (
	"context"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
)

// AddDirective stores an operator steering message for a task.
func (s *Store) AddDirective(ctx context.Context, d domain.Directive) (domain.Directive, error) {
	if d.ID == "" {
		d.ID = newID()
	}
	if d.CreatedAt.IsZero() {
		d.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO directives(id,task_id,text,by,consumed,created_at) VALUES(?,?,?,?,?,?)`,
		d.ID, d.TaskID, d.Text, d.By, boolToInt(d.Consumed), d.CreatedAt)
	return d, err
}

// ListDirectives returns a task's directives oldest first. With onlyPending it
// returns only the ones not yet injected into the agent's context.
func (s *Store) ListDirectives(ctx context.Context, taskID string, onlyPending bool) ([]domain.Directive, error) {
	q := `SELECT id,task_id,text,by,consumed,created_at FROM directives WHERE task_id=?`
	if onlyPending {
		q += ` AND consumed=0`
	}
	q += ` ORDER BY created_at ASC`
	rows, err := s.db.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Directive
	for rows.Next() {
		var d domain.Directive
		var consumed int
		if err := rows.Scan(&d.ID, &d.TaskID, &d.Text, &d.By, &consumed, &d.CreatedAt); err != nil {
			return nil, err
		}
		d.Consumed = consumed != 0
		out = append(out, d)
	}
	return out, rows.Err()
}

// MarkDirectiveConsumed flags a directive as delivered to the agent.
func (s *Store) MarkDirectiveConsumed(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE directives SET consumed=1 WHERE id=?`, id)
	return err
}
