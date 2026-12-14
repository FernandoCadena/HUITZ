package api

import (
	"net/http"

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
