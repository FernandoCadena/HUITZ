package store

import (
	"context"
	"database/sql"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
)

// ---------------------------------------------------------------------------
// Users
// ---------------------------------------------------------------------------

const userCols = `id,username,password_hash,mfa_secret,mfa_enabled,must_change,failed_count,locked_until,created_at,updated_at,role`

func scanUser(sc interface{ Scan(...any) error }) (domain.User, error) {
	var u domain.User
	var mfaEnabled, mustChange int
	var locked sql.NullTime
	err := sc.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.MFASecret, &mfaEnabled, &mustChange,
		&u.FailedCount, &locked, &u.CreatedAt, &u.UpdatedAt, &u.Role)
	if err != nil {
		return u, err
	}
	u.MFAEnabled = mfaEnabled != 0
	u.MustChange = mustChange != 0
	if locked.Valid {
		t := locked.Time
		u.LockedUntil = &t
	}
	return u, nil
}

// CreateUser inserts a new user.
func (s *Store) CreateUser(ctx context.Context, u domain.User) (domain.User, error) {
	now := time.Now().UTC()
	if u.ID == "" {
		u.ID = newID()
	}
	u.CreatedAt, u.UpdatedAt = now, now
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO users(id,username,password_hash,mfa_secret,mfa_enabled,must_change,failed_count,locked_until,created_at,updated_at,role)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`,
		u.ID, u.Username, u.PasswordHash, u.MFASecret, b2i(u.MFAEnabled), b2i(u.MustChange),
		u.FailedCount, nullTime(u.LockedUntil), u.CreatedAt, u.UpdatedAt, u.Role)
	return u, err
}

// ListUsers returns all users, oldest first (for the admin users page).
func (s *Store) ListUsers(ctx context.Context) ([]domain.User, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+userCols+` FROM users ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// SetUserRole updates a user's role ("admin" or "member").
func (s *Store) SetUserRole(ctx context.Context, userID, role string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET role=?, updated_at=? WHERE id=?`, role, time.Now().UTC(), userID)
	return err
}

// DeleteUser removes a user and their sessions.
func (s *Store) DeleteUser(ctx context.Context, userID string) error {
	_ = s.DeleteUserSessions(ctx, userID)
	_, err := s.db.ExecContext(ctx, `DELETE FROM users WHERE id=?`, userID)
	return err
}

func (s *Store) GetUserByUsername(ctx context.Context, username string) (domain.User, error) {
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userCols+` FROM users WHERE username=?`, username))
}

func (s *Store) GetUser(ctx context.Context, id string) (domain.User, error) {
	return scanUser(s.db.QueryRowContext(ctx,
		`SELECT `+userCols+` FROM users WHERE id=?`, id))
}

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n)
	return n, err
}

// SetPassword updates the hash and clears must_change.
func (s *Store) SetPassword(ctx context.Context, userID, hash string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET password_hash=?, must_change=0, updated_at=? WHERE id=?`,
		hash, time.Now().UTC(), userID)
	return err
}

// SetMFA sets the TOTP secret and enabled flag.
func (s *Store) SetMFA(ctx context.Context, userID, secret string, enabled bool) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET mfa_secret=?, mfa_enabled=?, updated_at=? WHERE id=?`,
		secret, b2i(enabled), time.Now().UTC(), userID)
	return err
}

// RecordLoginFailure increments the failed counter and sets a lock when it
// reaches the threshold; returns the updated user.
func (s *Store) RecordLoginFailure(ctx context.Context, userID string, threshold int, lockFor time.Duration) error {
	u, err := s.GetUser(ctx, userID)
	if err != nil {
		return err
	}
	u.FailedCount++
	var locked any
	if u.FailedCount >= threshold {
		locked = time.Now().UTC().Add(lockFor)
	}
	_, err = s.db.ExecContext(ctx,
		`UPDATE users SET failed_count=?, locked_until=?, updated_at=? WHERE id=?`,
		u.FailedCount, locked, time.Now().UTC(), userID)
	return err
}

// ClearLoginFailures resets the counter and lock on a successful login.
func (s *Store) ClearLoginFailures(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE users SET failed_count=0, locked_until=NULL, updated_at=? WHERE id=?`,
		time.Now().UTC(), userID)
	return err
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

// CreateSession stores a session keyed by the hashed token id.
func (s *Store) CreateSession(ctx context.Context, sess domain.Session) error {
	if sess.CreatedAt.IsZero() {
		sess.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sessions(id,user_id,csrf_token,mfa_pending,created_at,expires_at)
		VALUES(?,?,?,?,?,?)`,
		sess.ID, sess.UserID, sess.CSRFToken, b2i(sess.MFAPending), sess.CreatedAt, sess.ExpiresAt)
	return err
}

// GetSession fetches a non-expired session by hashed id.
func (s *Store) GetSession(ctx context.Context, id string) (domain.Session, error) {
	var sess domain.Session
	var pending int
	err := s.db.QueryRowContext(ctx, `
		SELECT id,user_id,csrf_token,mfa_pending,created_at,expires_at
		FROM sessions WHERE id=? AND expires_at > ?`,
		id, time.Now().UTC()).
		Scan(&sess.ID, &sess.UserID, &sess.CSRFToken, &pending, &sess.CreatedAt, &sess.ExpiresAt)
	sess.MFAPending = pending != 0
	return sess, err
}

// ClearSessionMFAPending promotes a half-authenticated session to full.
func (s *Store) ClearSessionMFAPending(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE sessions SET mfa_pending=0 WHERE id=?`, id)
	return err
}

// DeleteSession removes one session (logout).
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE id=?`, id)
	return err
}

// DeleteUserSessions removes all of a user's sessions (e.g. after a password
// change, to invalidate other devices).
func (s *Store) DeleteUserSessions(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE user_id=?`, userID)
	return err
}

// PurgeExpiredSessions deletes sessions past their expiry.
func (s *Store) PurgeExpiredSessions(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, time.Now().UTC())
	return err
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
