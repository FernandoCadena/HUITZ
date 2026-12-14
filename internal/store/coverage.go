package store

import (
	"context"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
)

const coverageCols = `id,task_id,label,kind,status,note,created_at,updated_at`

func scanCoverage(sc interface{ Scan(...any) error }) (domain.CoverageItem, error) {
	var c domain.CoverageItem
	err := sc.Scan(&c.ID, &c.TaskID, &c.Label, &c.Kind, &c.Status, &c.Note, &c.CreatedAt, &c.UpdatedAt)
	return c, err
}

// AddCoverage puts a surface on the frontier. Re-adding the same (task,label)
// refreshes its kind without resetting status, so the frontier stays idempotent.
func (s *Store) AddCoverage(ctx context.Context, c domain.CoverageItem) (domain.CoverageItem, error) {
	now := time.Now().UTC()
	if c.ID == "" {
		c.ID = newID()
	}
	if c.Status == "" {
		c.Status = domain.CoveragePending
	}
	c.CreatedAt, c.UpdatedAt = now, now
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO coverage_items(`+coverageCols+`)
		VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(task_id,label) DO UPDATE SET
			kind=excluded.kind, updated_at=excluded.updated_at`,
		c.ID, c.TaskID, c.Label, c.Kind, c.Status, c.Note, c.CreatedAt, c.UpdatedAt)
	if err != nil {
		return domain.CoverageItem{}, err
	}
	return s.getCoverageByLabel(ctx, c.TaskID, c.Label)
}

func (s *Store) getCoverageByLabel(ctx context.Context, taskID, label string) (domain.CoverageItem, error) {
	return scanCoverage(s.db.QueryRowContext(ctx,
		`SELECT `+coverageCols+` FROM coverage_items WHERE task_id=? AND label=?`, taskID, label))
}

// SetCoverageStatus moves a surface to a new status with a result note.
func (s *Store) SetCoverageStatus(ctx context.Context, id string, status domain.CoverageStatus, note string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE coverage_items SET status=?, note=?, updated_at=? WHERE id=?`,
		status, note, time.Now().UTC(), id)
	return err
}

// ListCoverage returns a task's frontier ordered pending-first then by age.
func (s *Store) ListCoverage(ctx context.Context, taskID string) ([]domain.CoverageItem, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+coverageCols+` FROM coverage_items WHERE task_id=?
		ORDER BY CASE status WHEN 'active' THEN 0 WHEN 'pending' THEN 1 WHEN 'covered' THEN 2 ELSE 3 END, created_at`,
		taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.CoverageItem
	for rows.Next() {
		c, err := scanCoverage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
