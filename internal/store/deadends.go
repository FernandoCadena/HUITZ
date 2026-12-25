package store

import (
	"context"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
)

// RecordDeadEnd remembers that a command primitive died in this task, so the
// agent (and sibling workers / a later resume) does not burn turns re-running it.
// Idempotent on (task_id, key): a repeat updates the reason and count.
func (s *Store) RecordDeadEnd(ctx context.Context, taskID, key, reason string) error {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO dead_ends(id,task_id,key,reason,hits,created_at,updated_at)
		VALUES(?,?,?,?,1,?,?)
		ON CONFLICT(task_id,key) DO UPDATE SET
			reason=excluded.reason, hits=dead_ends.hits+1, updated_at=excluded.updated_at`,
		newID(), taskID, key, reason, now, now)
	return err
}

// DeadEndReason returns the recorded reason if key is a known dead-end for the
// task, and whether it was found.
func (s *Store) DeadEndReason(ctx context.Context, taskID, key string) (string, bool) {
	var reason string
	err := s.db.QueryRowContext(ctx,
		`SELECT reason FROM dead_ends WHERE task_id=? AND key=?`, taskID, key).Scan(&reason)
	if err != nil {
		return "", false
	}
	return reason, true
}

// ListDeadEnds returns a task's dead ends, most recent first.
func (s *Store) ListDeadEnds(ctx context.Context, taskID string) ([]domain.DeadEnd, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT key,reason,hits,updated_at FROM dead_ends WHERE task_id=? ORDER BY updated_at DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.DeadEnd
	for rows.Next() {
		var d domain.DeadEnd
		if err := rows.Scan(&d.Key, &d.Reason, &d.Hits, &d.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}
