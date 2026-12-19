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
const settingLLMProfilesKey = "llm_profiles"
const settingOrchestratorKey = "orchestrator"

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

// GetLLMProfiles returns the web-configured LLM pool (named profiles with
// roles), or an empty slice when none are saved.
func (s *Store) GetLLMProfiles(ctx context.Context) ([]domain.LLMProfile, error) {
	raw, ok, err := s.getSetting(ctx, settingLLMProfilesKey)
	if err != nil || !ok {
		return nil, err
	}
	var out []domain.LLMProfile
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, err
	}
	return out, nil
}

// SetLLMProfiles persists the full LLM pool (replacing any previous list). An
// empty list clears it so the engine falls back to the single override / env.
func (s *Store) SetLLMProfiles(ctx context.Context, profiles []domain.LLMProfile) error {
	if len(profiles) == 0 {
		_, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key=?`, settingLLMProfilesKey)
		return err
	}
	b, err := json.Marshal(profiles)
	if err != nil {
		return err
	}
	return s.setSetting(ctx, settingLLMProfilesKey, string(b))
}

// GetOrchestrator returns the web-configured orchestrator mode ("single" or
// "planner-worker"), or ok=false when the operator has not chosen one (then the
// engine uses its startup HUITZ_ORCHESTRATOR config).
func (s *Store) GetOrchestrator(ctx context.Context) (string, bool, error) {
	return s.getSetting(ctx, settingOrchestratorKey)
}

// SetOrchestrator saves the orchestrator mode. An empty value clears it.
func (s *Store) SetOrchestrator(ctx context.Context, mode string) error {
	if mode == "" {
		_, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key=?`, settingOrchestratorKey)
		return err
	}
	return s.setSetting(ctx, settingOrchestratorKey, mode)
}
