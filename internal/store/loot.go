package store

import (
	"context"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/google/uuid"
)

// AddLoot stores a piece of loot, deduped per task by (kind, value): a repeat is a
// no-op that returns the existing-or-new row without error.
func (s *Store) AddLoot(ctx context.Context, l domain.Loot) (domain.Loot, error) {
	if l.ID == "" {
		l.ID = uuid.NewString()
	}
	l.CreatedAt = time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO loot(id,task_id,company_id,kind,value,source,notes,created_at)
		VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(task_id,kind,value) DO NOTHING`,
		l.ID, l.TaskID, l.CompanyID, string(l.Kind), l.Value, l.Source, l.Notes, l.CreatedAt)
	return l, err
}

func scanLoot(rows interface{ Scan(...any) error }) (domain.Loot, error) {
	var l domain.Loot
	var kind string
	err := rows.Scan(&l.ID, &l.TaskID, &l.CompanyID, &kind, &l.Value, &l.Source, &l.Notes, &l.CreatedAt)
	l.Kind = domain.LootKind(kind)
	return l, err
}

const lootCols = `id,task_id,company_id,kind,value,source,notes,created_at`

// ListLoot returns a task's loot, newest first.
func (s *Store) ListLoot(ctx context.Context, taskID string) ([]domain.Loot, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+lootCols+` FROM loot WHERE task_id=? ORDER BY created_at DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Loot
	for rows.Next() {
		l, err := scanLoot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// ListLootByCompany returns all loot for an engagement, newest first.
func (s *Store) ListLootByCompany(ctx context.Context, companyID string) ([]domain.Loot, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+lootCols+` FROM loot WHERE company_id=? ORDER BY created_at DESC`, companyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Loot
	for rows.Next() {
		l, err := scanLoot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}
