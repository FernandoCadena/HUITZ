// Package store is HUITZ's persistence layer: a pure-Go SQLite database
// (modernc.org/sqlite, no cgo) behind database/sql. One Store value is shared
// across the process; SQLite serializes writers, which suits a single-node
// self-hosted engine. The schema is applied on Open.
package store

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"

	"github.com/fernandocadena/huitz/internal/domain"
)

//go:embed schema.sql
var schemaSQL string

// Store wraps the database handle.
type Store struct {
	db *sql.DB
}

// Open opens (creating if needed) the SQLite database at path and applies the
// schema. The returned Store must be closed by the caller.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// SQLite is happiest with a single open connection for writes.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schemaSQL); err != nil {
		db.Close()
		return nil, fmt.Errorf("apply schema: %w", err)
	}
	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return &Store{db: db}, nil
}

// migrate applies additive column migrations that CREATE TABLE IF NOT EXISTS
// cannot (SQLite skips an existing table). Each ADD COLUMN is idempotent: a
// "duplicate column" error on an already-migrated database is ignored.
func migrate(db *sql.DB) error {
	alters := []string{
		`ALTER TABLE tasks ADD COLUMN auto_approve INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE tasks ADD COLUMN agent_profile TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE tasks ADD COLUMN phase TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE tasks ADD COLUMN source_dir TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE findings ADD COLUMN kind TEXT NOT NULL DEFAULT 'dast'`,
		`ALTER TABLE companies ADD COLUMN source_dir TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE tasks ADD COLUMN skip_scope_precheck INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE findings ADD COLUMN effect TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE findings ADD COLUMN verify_cmd TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE tasks ADD COLUMN foothold_at TIMESTAMP`,
		`ALTER TABLE findings ADD COLUMN cvss TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE findings ADD COLUMN remediation TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE companies ADD COLUMN auth_json TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE companies ADD COLUMN owner_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE findings ADD COLUMN validates TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE conclusions ADD COLUMN probability REAL NOT NULL DEFAULT 0`,
		`ALTER TABLE conclusions ADD COLUMN hyp_state TEXT NOT NULL DEFAULT 'open'`,
		`ALTER TABLE conclusions ADD COLUMN ttl_turns INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE conclusions ADD COLUMN turns_alive INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE conclusions ADD COLUMN updated_at TIMESTAMP`,
	}
	for _, q := range alters {
		if _, err := db.Exec(q); err != nil && !strings.Contains(err.Error(), "duplicate column") {
			return err
		}
	}
	return nil
}

// Close releases the database handle.
func (s *Store) Close() error { return s.db.Close() }

// DB exposes the underlying handle for advanced callers (tests).
func (s *Store) DB() *sql.DB { return s.db }

func newID() string { return uuid.NewString() }

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "null"
	}
	return string(b)
}

func fromJSON(s string, v any) {
	if s == "" {
		return
	}
	_ = json.Unmarshal([]byte(s), v)
}

// ---------------------------------------------------------------------------
// Companies
// ---------------------------------------------------------------------------

func (s *Store) CreateCompany(ctx context.Context, name string) (domain.Company, error) {
	c := domain.Company{ID: newID(), Name: name, CreatedAt: time.Now().UTC()}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO companies(id,name,created_at) VALUES(?,?,?)`,
		c.ID, c.Name, c.CreatedAt)
	return c, err
}

func (s *Store) GetCompany(ctx context.Context, id string) (domain.Company, error) {
	var c domain.Company
	var authJSON, owner string
	err := s.db.QueryRowContext(ctx,
		`SELECT id,name,source_dir,auth_json,owner_id,created_at FROM companies WHERE id=?`, id).
		Scan(&c.ID, &c.Name, &c.SourceDir, &authJSON, &owner, &c.CreatedAt)
	c.Auth = parseAuth(authJSON)
	c.OwnerID = owner
	return c, err
}

// SetCompanyOwner records who created (owns) an engagement.
func (s *Store) SetCompanyOwner(ctx context.Context, id, ownerID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE companies SET owner_id=? WHERE id=?`, ownerID, id)
	return err
}

// ListCompaniesByOwner returns only the engagements owned by ownerID, newest first.
func (s *Store) ListCompaniesByOwner(ctx context.Context, ownerID string) ([]domain.Company, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,name,source_dir,auth_json,owner_id,created_at FROM companies WHERE owner_id=? ORDER BY created_at DESC`, ownerID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCompanyRows(rows)
}

// scanCompanyRows scans a companies query that selects
// id,name,source_dir,auth_json,owner_id,created_at.
func scanCompanyRows(rows *sql.Rows) ([]domain.Company, error) {
	var out []domain.Company
	for rows.Next() {
		var c domain.Company
		var authJSON, owner string
		if err := rows.Scan(&c.ID, &c.Name, &c.SourceDir, &authJSON, &owner, &c.CreatedAt); err != nil {
			return nil, err
		}
		c.Auth = parseAuth(authJSON)
		c.OwnerID = owner
		out = append(out, c)
	}
	return out, rows.Err()
}

// parseAuth unmarshals a stored auth_json blob; "" or invalid -> nil.
func parseAuth(s string) *domain.AuthConfig {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var a domain.AuthConfig
	if json.Unmarshal([]byte(s), &a) != nil || !a.Configured() {
		return nil
	}
	return &a
}

// SetCompanyAuth stores (or clears with nil) an engagement's authentication.
func (s *Store) SetCompanyAuth(ctx context.Context, id string, a *domain.AuthConfig) error {
	blob := ""
	if a.Configured() {
		b, _ := json.Marshal(a)
		blob = string(b)
	}
	_, err := s.db.ExecContext(ctx, `UPDATE companies SET auth_json=? WHERE id=?`, blob, id)
	return err
}

// SetCompanySourceDir sets (or clears) an engagement's authorized source tree.
func (s *Store) SetCompanySourceDir(ctx context.Context, id, dir string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE companies SET source_dir=? WHERE id=?`, dir, id)
	return err
}

func (s *Store) ListCompanies(ctx context.Context) ([]domain.Company, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,name,source_dir,auth_json,owner_id,created_at FROM companies ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanCompanyRows(rows)
}

// ---------------------------------------------------------------------------
// Scope rules
// ---------------------------------------------------------------------------

func (s *Store) AddScopeRule(ctx context.Context, companyID, kind, value, note string) (domain.ScopeRule, error) {
	r := domain.ScopeRule{
		ID: newID(), CompanyID: companyID, Kind: kind, Value: value, Note: note,
		CreatedAt: time.Now().UTC(),
	}
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO scope_rules(id,company_id,kind,value,note,created_at) VALUES(?,?,?,?,?,?)`,
		r.ID, r.CompanyID, r.Kind, r.Value, r.Note, r.CreatedAt)
	return r, err
}

func (s *Store) ListScopeRules(ctx context.Context, companyID string) ([]domain.ScopeRule, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id,company_id,kind,value,note,created_at FROM scope_rules WHERE company_id=? ORDER BY created_at`,
		companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.ScopeRule
	for rows.Next() {
		var r domain.ScopeRule
		if err := rows.Scan(&r.ID, &r.CompanyID, &r.Kind, &r.Value, &r.Note, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetScopeRule returns one scope rule by id (to check ownership before deleting).
func (s *Store) GetScopeRule(ctx context.Context, id string) (domain.ScopeRule, error) {
	var r domain.ScopeRule
	err := s.db.QueryRowContext(ctx,
		`SELECT id,company_id,kind,value,note,created_at FROM scope_rules WHERE id=?`, id).
		Scan(&r.ID, &r.CompanyID, &r.Kind, &r.Value, &r.Note, &r.CreatedAt)
	return r, err
}

func (s *Store) DeleteScopeRule(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM scope_rules WHERE id=?`, id)
	return err
}

// ---------------------------------------------------------------------------
// Assets (shared asset graph)
// ---------------------------------------------------------------------------

// UpsertAsset inserts an asset or returns the existing one for
// (company, kind, value), merging attrs. It is the write-back primitive for
// the asset graph.
func (s *Store) UpsertAsset(ctx context.Context, a domain.Asset) (domain.Asset, error) {
	now := time.Now().UTC()
	if a.ID == "" {
		a.ID = newID()
	}
	a.CreatedAt, a.UpdatedAt = now, now
	if a.Attrs == nil {
		a.Attrs = map[string]string{}
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO assets(id,company_id,kind,value,attrs,first_task,created_at,updated_at)
		VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(company_id,kind,value) DO UPDATE SET
			attrs=excluded.attrs, updated_at=excluded.updated_at`,
		a.ID, a.CompanyID, a.Kind, a.Value, mustJSON(a.Attrs), a.FirstTask, a.CreatedAt, a.UpdatedAt)
	if err != nil {
		return domain.Asset{}, err
	}
	// Re-read to return the canonical row (id may belong to a prior insert).
	return s.getAssetByKey(ctx, a.CompanyID, string(a.Kind), a.Value)
}

func (s *Store) getAssetByKey(ctx context.Context, companyID, kind, value string) (domain.Asset, error) {
	var a domain.Asset
	var attrs string
	err := s.db.QueryRowContext(ctx, `
		SELECT id,company_id,kind,value,attrs,first_task,created_at,updated_at
		FROM assets WHERE company_id=? AND kind=? AND value=?`,
		companyID, kind, value).
		Scan(&a.ID, &a.CompanyID, &a.Kind, &a.Value, &attrs, &a.FirstTask, &a.CreatedAt, &a.UpdatedAt)
	fromJSON(attrs, &a.Attrs)
	return a, err
}

func (s *Store) ListAssets(ctx context.Context, companyID string) ([]domain.Asset, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id,company_id,kind,value,attrs,first_task,created_at,updated_at
		FROM assets WHERE company_id=? ORDER BY kind,value`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Asset
	for rows.Next() {
		var a domain.Asset
		var attrs string
		if err := rows.Scan(&a.ID, &a.CompanyID, &a.Kind, &a.Value, &attrs, &a.FirstTask, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, err
		}
		fromJSON(attrs, &a.Attrs)
		out = append(out, a)
	}
	return out, rows.Err()
}

// LinkAssets records a directed edge between two assets, ignoring duplicates.
func (s *Store) LinkAssets(ctx context.Context, companyID, fromID, toID, relation string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO asset_edges(id,company_id,from_id,to_id,relation,created_at)
		VALUES(?,?,?,?,?,?)
		ON CONFLICT(company_id,from_id,to_id,relation) DO NOTHING`,
		newID(), companyID, fromID, toID, relation, time.Now().UTC())
	return err
}

// ---------------------------------------------------------------------------
// Audit trail
// ---------------------------------------------------------------------------

// Audit appends one immutable audit line. Failures are returned but callers
// generally log-and-continue: the audit trail must never block the engine.
func (s *Store) Audit(ctx context.Context, e domain.AuditEvent) error {
	if e.ID == "" {
		e.ID = newID()
	}
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	if e.Fields == nil {
		e.Fields = map[string]string{}
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_events(id,company_id,task_id,kind,message,fields,at)
		VALUES(?,?,?,?,?,?,?)`,
		e.ID, e.CompanyID, e.TaskID, e.Kind, e.Message, mustJSON(e.Fields), e.At)
	return err
}

// ActivitySignal returns a cheap value that changes whenever engagement activity
// happens: the number of audit events and the latest event time. The dashboard SSE
// polls it to decide when to tell the browser to refresh, instead of a blind timer.
func (s *Store) ActivitySignal(ctx context.Context) (string, error) {
	var n int64
	var last sql.NullString
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*), MAX(at) FROM audit_events`).Scan(&n, &last)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%d|%s", n, last.String), nil
}

func (s *Store) ListAudit(ctx context.Context, taskID string, limit int) ([]domain.AuditEvent, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id,company_id,task_id,kind,message,fields,at
		FROM audit_events WHERE (?='' OR task_id=?) ORDER BY at DESC LIMIT ?`,
		taskID, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.AuditEvent
	for rows.Next() {
		var e domain.AuditEvent
		var fields string
		if err := rows.Scan(&e.ID, &e.CompanyID, &e.TaskID, &e.Kind, &e.Message, &fields, &e.At); err != nil {
			return nil, err
		}
		fromJSON(fields, &e.Fields)
		out = append(out, e)
	}
	return out, rows.Err()
}
