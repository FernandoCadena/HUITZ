package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
)

const settingLLMKey = "llm"

// getSetting returns a raw setting value, or ("", false) when absent.
func (s *Store) getSetting(ctx context.Context, key string) (string, bool, error) {
	var v string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

// setSetting upserts a raw setting value.
func (s *Store) setSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO settings(key,value,updated_at) VALUES(?,?,?)
		ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		key, value, time.Now().UTC())
	return err
}

// GetLLMSettings returns the web-configured LLM override, or ok=false when none
// has been saved (then the engine uses the startup environment config).
func (s *Store) GetLLMSettings(ctx context.Context) (domain.LLMSettings, bool, error) {
	raw, ok, err := s.getSetting(ctx, settingLLMKey)
	if err != nil || !ok {
		return domain.LLMSettings{}, false, err
	}
	var cfg domain.LLMSettings
	if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
		return domain.LLMSettings{}, false, err
	}
	return cfg, true, nil
}

// SetLLMSettings saves the web-configured LLM override.
func (s *Store) SetLLMSettings(ctx context.Context, cfg domain.LLMSettings) error {
	cfg.UpdatedAt = time.Now().UTC()
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return s.setSetting(ctx, settingLLMKey, string(b))
}

// ClearLLMSettings removes the override so the engine falls back to env config.
func (s *Store) ClearLLMSettings(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key=?`, settingLLMKey)
	return err
}
