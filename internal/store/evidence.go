package store

import (
	"context"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
)

// ---------------------------------------------------------------------------
// Evidence ledger
// ---------------------------------------------------------------------------

const evidenceCols = `id,task_id,seq,kind,content_sha256,prev_chain,chain_hash,signature,size,meta,created_at`

func scanEvidence(sc interface{ Scan(...any) error }) (domain.Evidence, error) {
	var e domain.Evidence
	var meta string
	err := sc.Scan(&e.ID, &e.TaskID, &e.Seq, &e.Kind, &e.ContentSHA256, &e.PrevChain,
		&e.ChainHash, &e.Signature, &e.Size, &meta, &e.CreatedAt)
	if err != nil {
		return e, err
	}
	fromJSON(meta, &e.Meta)
	return e, nil
}

// AppendEvidence inserts a prepared ledger record. The caller (internal/evidence)
// computes seq, hashes and signature; the store only persists them, enforcing the
// per-task seq uniqueness that makes gaps and reorders detectable.
func (s *Store) AppendEvidence(ctx context.Context, e domain.Evidence) (domain.Evidence, error) {
	if e.ID == "" {
		e.ID = newID()
	}
	if e.CreatedAt.IsZero() {
		e.CreatedAt = time.Now().UTC()
	}
	if e.Meta == nil {
		e.Meta = map[string]string{}
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO evidence(`+evidenceCols+`)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, e.TaskID, e.Seq, e.Kind, e.ContentSHA256, e.PrevChain, e.ChainHash,
		e.Signature, e.Size, mustJSON(e.Meta), e.CreatedAt)
	return e, err
}

// LastEvidence returns the most recent (highest seq) record for a task, or
// ok=false when the ledger is empty.
func (s *Store) LastEvidence(ctx context.Context, taskID string) (domain.Evidence, bool, error) {
	e, err := scanEvidence(s.db.QueryRowContext(ctx,
		`SELECT `+evidenceCols+` FROM evidence WHERE task_id=? ORDER BY seq DESC LIMIT 1`, taskID))
	if err != nil {
		// sql.ErrNoRows -> empty ledger, not a failure.
		return domain.Evidence{}, false, nil
	}
	return e, true, nil
}

// GetEvidence returns one record by id.
func (s *Store) GetEvidence(ctx context.Context, id string) (domain.Evidence, error) {
	return scanEvidence(s.db.QueryRowContext(ctx,
		`SELECT `+evidenceCols+` FROM evidence WHERE id=?`, id))
}

// ListEvidence returns a task's ledger in append order (seq ascending).
func (s *Store) ListEvidence(ctx context.Context, taskID string) ([]domain.Evidence, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+evidenceCols+` FROM evidence WHERE task_id=? ORDER BY seq`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Evidence
	for rows.Next() {
		e, err := scanEvidence(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ListAllEvidenceTasks returns the distinct task ids that have ledger records,
// so a global verify can walk every task.
func (s *Store) ListAllEvidenceTasks(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT task_id FROM evidence ORDER BY task_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
