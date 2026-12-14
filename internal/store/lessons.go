package store

import (
	"context"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
)

const lessonCols = `id,scope,kind,text,source,uses,enabled,created_at,updated_at`

func scanLesson(sc interface{ Scan(...any) error }) (domain.Lesson, error) {
	var l domain.Lesson
	var enabled int
	if err := sc.Scan(&l.ID, &l.Scope, &l.Kind, &l.Text, &l.Source, &l.Uses, &enabled, &l.CreatedAt, &l.UpdatedAt); err != nil {
		return l, err
	}
	l.Enabled = enabled != 0
	return l, nil
}

// UpsertLesson inserts a lesson or refreshes the one with the same (scope,text),
// so recording the same lesson twice does not duplicate it.
func (s *Store) UpsertLesson(ctx context.Context, l domain.Lesson) (domain.Lesson, error) {
	now := time.Now().UTC()
	if l.ID == "" {
		l.ID = newID()
	}
	if l.Scope == "" {
		l.Scope = "generic"
	}
	if l.Kind == "" {
		l.Kind = domain.LessonTip
	}
	l.CreatedAt, l.UpdatedAt = now, now
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO lessons(`+lessonCols+`)
		VALUES(?,?,?,?,?,?,?,?,?)
		ON CONFLICT(scope,text) DO UPDATE SET
			kind=excluded.kind, source=excluded.source, enabled=excluded.enabled,
			updated_at=excluded.updated_at`,
		l.ID, l.Scope, l.Kind, l.Text, l.Source, l.Uses, boolToInt(l.Enabled), l.CreatedAt, l.UpdatedAt)
	if err != nil {
		return domain.Lesson{}, err
	}
	return s.getLesson(ctx, l.Scope, l.Text)
}

func (s *Store) getLesson(ctx context.Context, scope, text string) (domain.Lesson, error) {
	return scanLesson(s.db.QueryRowContext(ctx,
		`SELECT `+lessonCols+` FROM lessons WHERE scope=? AND text=?`, scope, text))
}

// ListLessons returns lessons (optionally only enabled), most-used first.
func (s *Store) ListLessons(ctx context.Context, onlyEnabled bool) ([]domain.Lesson, error) {
	q := `SELECT ` + lessonCols + ` FROM lessons`
	if onlyEnabled {
		q += ` WHERE enabled=1`
	}
	q += ` ORDER BY uses DESC, created_at DESC`
	rows, err := s.db.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Lesson
	for rows.Next() {
		l, err := scanLesson(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// BumpLessonUses increments the recall counter for a lesson.
func (s *Store) BumpLessonUses(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE lessons SET uses=uses+1 WHERE id=?`, id)
	return err
}

// SetLessonEnabled toggles a lesson on or off (operator curation).
func (s *Store) SetLessonEnabled(ctx context.Context, id string, enabled bool) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE lessons SET enabled=?, updated_at=? WHERE id=?`, boolToInt(enabled), time.Now().UTC(), id)
	return err
}
