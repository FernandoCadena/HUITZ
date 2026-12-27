package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
)

const apiKeyCols = `id,user_id,name,prefix,hash,revoked,created_at,last_used_at`

func scanAPIKey(sc interface{ Scan(...any) error }) (domain.APIKey, error) {
	var k domain.APIKey
	var revoked int
	var last sql.NullTime
	err := sc.Scan(&k.ID, &k.UserID, &k.Name, &k.Prefix, &k.Hash, &revoked, &k.CreatedAt, &last)
	if err != nil {
		return k, err
	}
	k.Revoked = revoked != 0
	if last.Valid {
		t := last.Time
		k.LastUsedAt = &t
	}
	return k, nil
}

// CreateAPIKey stores a new API key (only its hash is kept).
func (s *Store) CreateAPIKey(ctx context.Context, k domain.APIKey) (domain.APIKey, error) {
	if k.ID == "" {
		k.ID = newID()
	}
	k.CreatedAt = time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO api_keys(id,user_id,name,prefix,hash,revoked,created_at,last_used_at)
		VALUES(?,?,?,?,?,0,?,NULL)`,
		k.ID, k.UserID, k.Name, k.Prefix, k.Hash, k.CreatedAt)
	return k, err
}

// GetAPIKeyByHash looks up a non-revoked key by its SHA-256 hash (for auth).
func (s *Store) GetAPIKeyByHash(ctx context.Context, hash string) (domain.APIKey, error) {
	return scanAPIKey(s.db.QueryRowContext(ctx,
		`SELECT `+apiKeyCols+` FROM api_keys WHERE hash=? AND revoked=0`, hash))
}

// ListAPIKeysByUser returns a user's keys, newest first.
func (s *Store) ListAPIKeysByUser(ctx context.Context, userID string) ([]domain.APIKey, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+apiKeyCols+` FROM api_keys WHERE user_id=? ORDER BY created_at DESC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.APIKey
	for rows.Next() {
		k, err := scanAPIKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// GetAPIKey returns one key by id (to check ownership before revoking).
func (s *Store) GetAPIKey(ctx context.Context, id string) (domain.APIKey, error) {
	return scanAPIKey(s.db.QueryRowContext(ctx,
		`SELECT `+apiKeyCols+` FROM api_keys WHERE id=?`, id))
}

// RevokeAPIKey marks a key revoked (it stays for the audit trail).
func (s *Store) RevokeAPIKey(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE api_keys SET revoked=1 WHERE id=?`, id)
	return err
}

// TouchAPIKey records the last-used time (best-effort).
func (s *Store) TouchAPIKey(ctx context.Context, id string) {
	_, _ = s.db.ExecContext(ctx, `UPDATE api_keys SET last_used_at=? WHERE id=?`, time.Now().UTC(), id)
}
