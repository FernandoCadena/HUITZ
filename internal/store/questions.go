package store

import (
	"context"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
)

const questionCols = `id,task_id,prompt,answer,state,answered_by,created_at,answered_at`

func scanQuestion(sc interface{ Scan(...any) error }) (domain.Question, error) {
	var q domain.Question
	var answered *time.Time
	err := sc.Scan(&q.ID, &q.TaskID, &q.Prompt, &q.Answer, &q.State, &q.AnsweredBy, &q.CreatedAt, &answered)
	if err != nil {
		return q, err
	}
	if answered != nil {
		q.AnsweredAt = *answered
	}
	return q, nil
}

// CreateQuestion records a pending side-question.
func (s *Store) CreateQuestion(ctx context.Context, q domain.Question) (domain.Question, error) {
	if q.ID == "" {
		q.ID = newID()
	}
	if q.State == "" {
		q.State = domain.QuestionPending
	}
	q.CreatedAt = time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO questions(`+questionCols+`)
		VALUES(?,?,?,?,?,?,?,?)`,
		q.ID, q.TaskID, q.Prompt, q.Answer, q.State, q.AnsweredBy, q.CreatedAt, nullTime(nil))
	return q, err
}

// GetQuestion loads one question by id.
func (s *Store) GetQuestion(ctx context.Context, id string) (domain.Question, error) {
	return scanQuestion(s.db.QueryRowContext(ctx,
		`SELECT `+questionCols+` FROM questions WHERE id=?`, id))
}

// AnswerQuestion records the operator's answer and marks the question answered.
func (s *Store) AnswerQuestion(ctx context.Context, id, answer, by string) (domain.Question, error) {
	now := time.Now().UTC()
	_, err := s.db.ExecContext(ctx, `
		UPDATE questions SET answer=?, state=?, answered_by=?, answered_at=? WHERE id=?`,
		answer, domain.QuestionAnswered, by, now, id)
	if err != nil {
		return domain.Question{}, err
	}
	return s.GetQuestion(ctx, id)
}

// ListQuestions returns a task's questions (optionally only pending), oldest
// first so Q&A reads in order.
func (s *Store) ListQuestions(ctx context.Context, taskID string, onlyPending bool) ([]domain.Question, error) {
	q := `SELECT ` + questionCols + ` FROM questions WHERE task_id=?`
	if onlyPending {
		q += ` AND state='pending'`
	}
	q += ` ORDER BY created_at`
	rows, err := s.db.QueryContext(ctx, q, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []domain.Question
	for rows.Next() {
		it, err := scanQuestion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}
