package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
)

// evidenceRecord is the JSON view of one ledger record. The raw request/response
// bytes are never inlined here; fetch them from /api/evidence/{id}/content.
type evidenceRecord struct {
	domain.Evidence
	ContentURL string `json:"content_url"`
}

// listTaskEvidence returns the tamper-evident ledger records for a task, newest
// last, together with a verification summary over the hash chain + signatures.
func (s *Server) listTaskEvidence(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	recs, err := s.Store.ListEvidence(r.Context(), taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]evidenceRecord, 0, len(recs))
	for _, e := range recs {
		out = append(out, evidenceRecord{Evidence: e, ContentURL: "/api/evidence/" + e.ID + "/content"})
	}
	resp := map[string]any{"records": out}
	if led := s.Engine.Evidence; led != nil {
		if rep, verr := led.Verify(r.Context(), taskID); verr == nil {
			resp["verify"] = rep
		}
	}
	writeJSON(w, 200, resp)
}

// listLessons returns reusable lessons (most-used first).
func (s *Server) listLessons(w http.ResponseWriter, r *http.Request) {
	ls, err := s.Store.ListLessons(r.Context(), false)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if ls == nil {
		ls = []domain.Lesson{}
	}
	writeJSON(w, 200, ls)
}

// upsertLesson records or refreshes a lesson.
func (s *Server) upsertLesson(w http.ResponseWriter, r *http.Request) {
	var in domain.Lesson
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if in.Text == "" {
		writeErr(w, 400, "text is required")
		return
	}
	in.Enabled = true
	l, err := s.Store.UpsertLesson(r.Context(), in)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, l)
}

// enableLesson toggles a lesson on/off for operator curation.
func (s *Server) enableLesson(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled bool `json:"enabled"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	if err := s.Store.SetLessonEnabled(r.Context(), r.PathValue("id"), in.Enabled); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": r.PathValue("id"), "enabled": in.Enabled})
}

// llmPool reports the LLM pool's profiles and live health.
func (s *Server) llmPool(w http.ResponseWriter, r *http.Request) {
	if s.Engine.Pool == nil {
		writeJSON(w, 200, map[string]any{"profiles": []any{}, "pooled": false})
		return
	}
	writeJSON(w, 200, map[string]any{"profiles": s.Engine.Pool.Snapshot(), "pooled": true})
}

// listAgents returns the agent profiles.
func (s *Server) listAgents(w http.ResponseWriter, r *http.Request) {
	ags, err := s.Store.ListAgents(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if ags == nil {
		ags = []domain.AgentProfile{}
	}
	writeJSON(w, 200, ags)
}

// upsertAgent creates or updates an agent profile by name.
func (s *Server) upsertAgent(w http.ResponseWriter, r *http.Request) {
	var in domain.AgentProfile
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if in.Name == "" {
		writeErr(w, 400, "name is required")
		return
	}
	ag, err := s.Store.UpsertAgent(r.Context(), in)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, ag)
}

// listQuestions returns a task's operator side-questions (oldest first).
func (s *Server) listQuestions(w http.ResponseWriter, r *http.Request) {
	qs, err := s.Store.ListQuestions(r.Context(), r.PathValue("id"), false)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if qs == nil {
		qs = []domain.Question{}
	}
	writeJSON(w, 200, qs)
}

// answerQuestion records an operator answer and resumes the task asynchronously.
func (s *Server) answerQuestion(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Answer string `json:"answer"`
		By     string `json:"by"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	q, err := s.Store.GetQuestion(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "question not found")
		return
	}
	by := in.By
	if by == "" {
		by = "api"
	}
	task, _ := s.Store.GetTask(r.Context(), q.TaskID)
	go func(skills []string) {
		rctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()
		if err := s.Engine.AnswerQuestion(rctx, q.ID, in.Answer, by, skills); err != nil {
			slog.Warn("api: answer-question resume error", "question", q.ID, "err", err.Error())
		}
	}(task.Skills)
	writeJSON(w, 202, map[string]string{"status": "accepted", "question_id": q.ID})
}

// listCoverage returns a task's exploration frontier (pending/active first).
func (s *Server) listCoverage(w http.ResponseWriter, r *http.Request) {
	cov, err := s.Store.ListCoverage(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if cov == nil {
		cov = []domain.CoverageItem{}
	}
	writeJSON(w, 200, cov)
}

// retestFinding re-verifies a finding by re-running its proof and judging
// whether the issue still reproduces. Runs synchronously and returns the retest.
func (s *Server) retestFinding(w http.ResponseWriter, r *http.Request) {
	by := "api"
	rt, err := s.Engine.Retest(r.Context(), r.PathValue("id"), by)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rt)
}

// listRetests returns a finding's retest history, newest first.
func (s *Server) listRetests(w http.ResponseWriter, r *http.Request) {
	rts, err := s.Store.ListRetests(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rts == nil {
		rts = []domain.Retest{}
	}
	writeJSON(w, 200, rts)
}

// getEvidenceContent streams the exact captured bytes of one ledger record. The
// content is served verbatim as text so an operator can read the raw HTTP flow.
func (s *Server) getEvidenceContent(w http.ResponseWriter, r *http.Request) {
	led := s.Engine.Evidence
	if led == nil {
		writeErr(w, 503, "evidence ledger not configured")
		return
	}
	e, err := s.Store.GetEvidence(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "evidence not found")
		return
	}
	content, err := led.ReadContent(e)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.WriteHeader(200)
	_, _ = w.Write(content)
}

// listTaskOOB returns the out-of-band callbacks recorded for a task: each is
// proof of a blind vulnerability, carrying the reason its token was planted and
// the evidence-ledger record that preserves the raw inbound request.
func (s *Server) listTaskOOB(w http.ResponseWriter, r *http.Request) {
	ins, err := s.Store.ListOOBInteractions(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if ins == nil {
		ins = []domain.OOBInteraction{}
	}
	writeJSON(w, 200, map[string]any{"interactions": ins, "count": len(ins)})
}

// listDirectives returns a task's operator steering messages.
func (s *Server) listDirectives(w http.ResponseWriter, r *http.Request) {
	ds, err := s.Store.ListDirectives(r.Context(), r.PathValue("id"), false)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if ds == nil {
		ds = []domain.Directive{}
	}
	writeJSON(w, 200, ds)
}

// postDirectiveAPI posts an operator steering message to a task; it is injected
// into the agent's context on its next turn.
func (s *Server) postDirectiveAPI(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Text string `json:"text"`
		By   string `json:"by"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	if strings.TrimSpace(in.Text) == "" {
		writeErr(w, 400, "text is required")
		return
	}
	d, err := s.Store.AddDirective(r.Context(), domain.Directive{TaskID: r.PathValue("id"), Text: in.Text, By: in.By})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, d)
}
