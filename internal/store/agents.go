package store

import (
	"context"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
)

const agentCols = `id,name,role,instructions,skills,enabled,created_at,updated_at`

func scanAgent(sc interface{ Scan(...any) error }) (domain.AgentProfile, error) {
	var a domain.AgentProfile
	var skills string
	var enabled int
	if err := sc.Scan(&a.ID, &a.Name, &a.Role, &a.Instructions, &skills, &enabled, &a.CreatedAt, &a.UpdatedAt); err != nil {
		return a, err
	}
	fromJSON(skills, &a.Skills)
	a.Enabled = enabled != 0
	return a, nil
}

// UpsertAgent inserts or updates an agent profile by name.
func (s *Store) UpsertAgent(ctx context.Context, a domain.AgentProfile) (domain.AgentProfile, error) {
	now := time.Now().UTC()
	if a.ID == "" {
		a.ID = newID()
	}
	a.CreatedAt, a.UpdatedAt = now, now
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO agents(`+agentCols+`)
		VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(name) DO UPDATE SET
			role=excluded.role, instructions=excluded.instructions,
			skills=excluded.skills, enabled=excluded.enabled, updated_at=excluded.updated_at`,
		a.ID, a.Name, a.Role, a.Instructions, mustJSON(a.Skills), boolToInt(a.Enabled), a.CreatedAt, a.UpdatedAt)
	if err != nil {
		return domain.AgentProfile{}, err
	}
	return s.GetAgentByName(ctx, a.Name)
}

// GetAgentByName loads one agent profile by name.
func (s *Store) GetAgentByName(ctx context.Context, name string) (domain.AgentProfile, error) {
	return scanAgent(s.db.QueryRowContext(ctx,
		`SELECT `+agentCols+` FROM agents WHERE name=?`, name))
}

// ListAgents returns agent profiles ordered by name.
func (s *Store) ListAgents(ctx context.Context) ([]domain.AgentProfile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+agentCols+` FROM agents ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.AgentProfile
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// CountAgents reports how many agent profiles exist (for first-run seeding).
func (s *Store) CountAgents(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM agents`).Scan(&n)
	return n, err
}

// DeleteAgent removes an agent profile by name.
func (s *Store) DeleteAgent(ctx context.Context, name string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM agents WHERE name=?`, name)
	return err
}
