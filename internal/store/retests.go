package store

import (
	"context"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
)

const retestCols = `id,finding_id,task_id,outcome,note,command_ids,evidence_ids,by,created_at,finished_at`

func scanRetest(sc interface{ Scan(...any) error }) (domain.Retest, error) {
	var r domain.Retest
	var cmdIDs, evIDs string
	var finished *time.Time
	err := sc.Scan(&r.ID, &r.FindingID, &r.TaskID, &r.Outcome, &r.Note, &cmdIDs, &evIDs, &r.By, &r.CreatedAt, &finished)
	if err != nil {
		return r, err
	}
	fromJSON(cmdIDs, &r.CommandIDs)
	fromJSON(evIDs, &r.EvidenceIDs)
	if finished != nil {
		r.FinishedAt = *finished
	}
	return r, nil
}

// CreateRetest inserts a new retest row (typically in the running state).
func (s *Store) CreateRetest(ctx context.Context, r domain.Retest) (domain.Retest, error) {
	if r.ID == "" {
		r.ID = newID()
	}
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now().UTC()
	}
	if r.Outcome == "" {
		r.Outcome = domain.RetestRunning
	}
	var finished *time.Time
	if !r.FinishedAt.IsZero() {
		finished = &r.FinishedAt
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO finding_retests(`+retestCols+`)
		VALUES(?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.FindingID, r.TaskID, r.Outcome, r.Note,
		mustJSON(r.CommandIDs), mustJSON(r.EvidenceIDs), r.By, r.CreatedAt, nullTime(finished))
	return r, err
}

// FinishRetest records the verdict and receipts of a completed retest.
func (s *Store) FinishRetest(ctx context.Context, r domain.Retest) error {
	if r.FinishedAt.IsZero() {
		r.FinishedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		UPDATE finding_retests
		SET outcome=?, note=?, command_ids=?, evidence_ids=?, finished_at=?
		WHERE id=?`,
		r.Outcome, r.Note, mustJSON(r.CommandIDs), mustJSON(r.EvidenceIDs), r.FinishedAt, r.ID)
	return err
}

// GetRetest loads one retest by id.
func (s *Store) GetRetest(ctx context.Context, id string) (domain.Retest, error) {
	return scanRetest(s.db.QueryRowContext(ctx,
		`SELECT `+retestCols+` FROM finding_retests WHERE id=?`, id))
}

// ListRetests returns a finding's retests, newest first.
func (s *Store) ListRetests(ctx context.Context, findingID string) ([]domain.Retest, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+retestCols+` FROM finding_retests WHERE finding_id=? ORDER BY created_at DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Retest
	for rows.Next() {
		r, err := scanRetest(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
