package engine

import (
	"context"
	"strings"

	"github.com/fernandocadena/huitz/internal/domain"
)

// relevantLessons picks enabled lessons that apply to this task: "generic" ones
// always, tagged ones when their tag appears in the goal or a known asset. It
// bumps each returned lesson's recall counter and caps the result.
func (e *Engine) relevantLessons(ctx context.Context, task domain.Task, cap int) []domain.Lesson {
	all, err := e.Store.ListLessons(ctx, true)
	if err != nil || len(all) == 0 {
		return nil
	}
	hay := strings.ToLower(task.Goal)
	if assets, aerr := e.Store.ListAssets(ctx, task.CompanyID); aerr == nil {
		for _, a := range assets {
			hay += " " + strings.ToLower(a.Value)
			for k, v := range a.Attrs {
				hay += " " + strings.ToLower(k) + " " + strings.ToLower(v)
			}
		}
	}
	var out []domain.Lesson
	for _, l := range all {
		scope := strings.ToLower(strings.TrimSpace(l.Scope))
		if scope == "" || scope == "generic" || strings.Contains(hay, scope) {
			out = append(out, l)
			if len(out) >= cap {
				break
			}
		}
	}
	for _, l := range out {
		_ = e.Store.BumpLessonUses(ctx, l.ID)
	}
	return out
}

// lessonsText renders selected lessons for a prompt block.
func lessonsText(ls []domain.Lesson) string {
	if len(ls) == 0 {
		return ""
	}
	var b strings.Builder
	for _, l := range ls {
		b.WriteString("  - [" + string(l.Kind) + "/" + l.Scope + "] " + l.Text + "\n")
	}
	return b.String()
}
