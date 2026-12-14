package api

import (
	"net/http"
	"strings"

	"github.com/fernandocadena/huitz/internal/report"
)

// engagementReport assembles and returns a company's report. The format query
// parameter selects the rendering: "html" (default) for a self-contained page,
// "md"/"markdown" for Markdown, "json" for the raw model. A "download" query
// forces an attachment Content-Disposition.
func (s *Server) engagementReport(w http.ResponseWriter, r *http.Request) {
	companyID := r.PathValue("id")
	b := report.New(s.Store, s.Engine.Evidence)
	m, err := b.Build(r.Context(), companyID, s.Version)
	if err != nil {
		writeErr(w, 404, "company not found")
		return
	}

	format := strings.ToLower(r.URL.Query().Get("format"))
	download := r.URL.Query().Get("download") != ""
	slug := safeSlug(m.Company.Name)

	switch format {
	case "json":
		writeJSON(w, 200, m)
		return
	case "md", "markdown":
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		if download {
			w.Header().Set("Content-Disposition", "attachment; filename=\"huitz-report-"+slug+".md\"")
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(m.Markdown()))
	default:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if download {
			w.Header().Set("Content-Disposition", "attachment; filename=\"huitz-report-"+slug+".html\"")
		}
		// The report HTML is self-contained: no scripts, no external assets.
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(m.HTML()))
	}
}

// safeSlug reduces a company name to a filename-safe slug.
func safeSlug(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '_':
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	if s == "" {
		return "engagement"
	}
	if len(s) > 48 {
		s = s[:48]
	}
	return s
}
