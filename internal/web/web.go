// Package web serves HUITZ's browser UI. It is deliberately server-rendered
// (html/template, no SPA, no client JS) so the attack surface is small and the
// defenses are simple to get right: auto-escaped output, a strict
// Content-Security-Policy with no inline scripts, opaque server-side sessions
// in a hardened cookie, synchronizer-token CSRF on every mutation, same-origin
// checks, and login lockout. The browser never sees the API bearer token; it
// authenticates with a session cookie, and the UI talks to the store and
// engine directly through these handlers.
package web

import (
	"context"
	"embed"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/fernandocadena/huitz/internal/config"
	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/engine"
	"github.com/fernandocadena/huitz/internal/skills"
	"github.com/fernandocadena/huitz/internal/store"
	"github.com/fernandocadena/huitz/internal/webauth"
)

//go:embed templates/*.html static/*
var assets embed.FS

const (
	sessionCookie = "huitz_session"
	sessionTTL    = 12 * time.Hour
	lockThreshold = 5
	lockDuration  = 15 * time.Minute
)

// Server renders and serves the web UI.
type Server struct {
	Store   *store.Store
	Engine  *engine.Engine
	Skills  *skills.Registry
	Cfg     config.Config
	Version string

	tmpl *template.Template
}

// New builds the web Server, parsing the embedded templates.
func New(st *store.Store, eng *engine.Engine, reg *skills.Registry, cfg config.Config, version string) (*Server, error) {
	t, err := template.New("").Funcs(funcs()).ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return &Server{Store: st, Engine: eng, Skills: reg, Cfg: cfg, Version: version, tmpl: t}, nil
}

// SeedDefaultUser creates the bootstrap operator account when no user exists.
// The password is hashed; must_change follows config so the shipped default
// credential is rotated on first login by default.
func (s *Server) SeedDefaultUser(ctx context.Context) error {
	n, err := s.Store.CountUsers(ctx)
	if err != nil || n > 0 {
		return err
	}
	hash, err := webauth.HashPassword(s.Cfg.DefaultPass)
	if err != nil {
		return err
	}
	_, err = s.Store.CreateUser(ctx, domain.User{
		Username:     s.Cfg.DefaultUser,
		PasswordHash: hash,
		MustChange:   s.Cfg.ForcePasswordChange,
		Role:         "admin",
	})
	if err == nil {
		slog.Warn("seeded default operator account — change its password",
			"user", s.Cfg.DefaultUser, "force_change", s.Cfg.ForcePasswordChange)
	}
	return err
}

// Routes returns the web handler tree wrapped in security-header middleware.
func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()

	// Static assets (CSS). Served with long cache; they are versioned by content.
	mux.Handle("GET /static/", http.FileServerFS(assets))

	// Public auth routes.
	mux.HandleFunc("GET /login", s.getLogin)
	mux.HandleFunc("POST /login", s.postLogin)
	mux.HandleFunc("POST /logout", s.protected(s.postLogout))
	mux.HandleFunc("GET /mfa", s.protected(s.getMFAChallenge))
	mux.HandleFunc("POST /mfa", s.protected(s.postMFAChallenge))

	// Forced password change (allowed while must_change).
	mux.HandleFunc("GET /change-password", s.protected(s.getChangePassword))
	mux.HandleFunc("POST /change-password", s.protected(s.postChangePassword))

	// App.
	mux.HandleFunc("GET /{$}", s.protected(s.getDashboard))
	mux.HandleFunc("GET /dashboard/stream", s.protected(s.getDashboardStream))
	mux.HandleFunc("POST /companies", s.protected(s.postCompany))
	mux.HandleFunc("POST /companies/{id}/source", s.protected(s.needCompany(s.postCompanySource)))
	mux.HandleFunc("POST /companies/{id}/auth", s.protected(s.needCompany(s.postCompanyAuth)))
	mux.HandleFunc("GET /companies/{id}", s.protected(s.needCompany(s.getCompany)))
	mux.HandleFunc("GET /companies/{id}/report", s.protected(s.needCompany(s.getReport)))
	mux.HandleFunc("POST /companies/{id}/scope", s.protected(s.needCompany(s.postScope)))
	mux.HandleFunc("POST /companies/{id}/delete", s.protected(s.needCompany(s.postDeleteCompany)))
	mux.HandleFunc("POST /scope/{id}/delete", s.protected(s.postDeleteScope))
	mux.HandleFunc("POST /tasks", s.protected(s.postTask))
	mux.HandleFunc("GET /tasks/{id}", s.protected(s.needTask(s.getTask)))
	mux.HandleFunc("GET /tasks/{id}/graph", s.protected(s.needTask(s.getTaskGraph)))
	mux.HandleFunc("GET /tasks/{id}/stream", s.protected(s.needTask(s.getTaskStream)))
	mux.HandleFunc("POST /tasks/{id}/cancel", s.protected(s.needTask(s.postCancelTask)))
	mux.HandleFunc("POST /tasks/{id}/delete", s.protected(s.needTask(s.postDeleteTask)))
	mux.HandleFunc("GET /flows/{id}", s.protected(s.getFlow))
	mux.HandleFunc("POST /approvals/{id}/decide", s.protected(s.postDecide))
	mux.HandleFunc("POST /approvals/approve-all", s.protected(s.requireAdmin(s.postApproveAllPending)))
	mux.HandleFunc("POST /tasks/{id}/approve-all", s.protected(s.needTask(s.postApproveAllTask)))
	mux.HandleFunc("POST /tasks/{id}/auto-approve", s.protected(s.needTask(s.postAutoApprove)))
	mux.HandleFunc("POST /tasks/{id}/say", s.protected(s.needTask(s.postDirective)))
	mux.HandleFunc("POST /tasks/{id}/retry", s.protected(s.needTask(s.postRetryTask)))
	mux.HandleFunc("POST /tasks/{id}/advance", s.protected(s.needTask(s.postAdvanceTaskPhase)))
	mux.HandleFunc("POST /tasks/{id}/pause", s.protected(s.needTask(s.postPauseTask)))
	mux.HandleFunc("POST /tasks/{id}/resume", s.protected(s.needTask(s.postResumeTask)))
	mux.HandleFunc("POST /companies/{id}/pause", s.protected(s.needCompany(s.postPauseCompany)))
	mux.HandleFunc("POST /companies/{id}/resume", s.protected(s.needCompany(s.postResumeCompany)))
	mux.HandleFunc("POST /agents", s.protected(s.postAgent))
	mux.HandleFunc("POST /agents/{name}/delete", s.protected(s.postDeleteAgent))
	mux.HandleFunc("GET /findings", s.protected(s.getFindings))
	mux.HandleFunc("GET /findings/{id}", s.protected(s.needFinding(s.getFinding)))
	mux.HandleFunc("POST /findings/{id}/retest", s.protected(s.needFinding(s.postRetest)))
	mux.HandleFunc("POST /questions/{id}/answer", s.protected(s.postAnswer))
	// Admin: user management (members see only their own engagements).
	mux.HandleFunc("GET /admin/users", s.protected(s.requireAdmin(s.getUsers)))
	mux.HandleFunc("POST /admin/users", s.protected(s.requireAdmin(s.postCreateUser)))
	mux.HandleFunc("POST /admin/users/{id}/role", s.protected(s.requireAdmin(s.postUserRole)))
	mux.HandleFunc("POST /admin/users/{id}/password", s.protected(s.requireAdmin(s.postResetUserPassword)))
	mux.HandleFunc("POST /admin/users/{id}/delete", s.protected(s.requireAdmin(s.postDeleteUser)))
	mux.HandleFunc("POST /settings/apikeys", s.protected(s.postCreateAPIKey))
	mux.HandleFunc("POST /settings/apikeys/{id}/revoke", s.protected(s.postRevokeAPIKey))
	mux.HandleFunc("GET /settings", s.protected(s.getSettings))
	mux.HandleFunc("POST /settings/password", s.protected(s.postSettingsPassword))
	mux.HandleFunc("POST /settings/llm", s.protected(s.postSettingsLLM))
	mux.HandleFunc("POST /settings/llm/clear", s.protected(s.postSettingsLLMClear))
	mux.HandleFunc("POST /settings/llm/test", s.protected(s.postSettingsLLMTest))
	mux.HandleFunc("POST /settings/llm/profiles", s.protected(s.postSettingsLLMProfile))
	mux.HandleFunc("POST /settings/llm/profiles/{name}/delete", s.protected(s.postSettingsLLMProfileDelete))
	mux.HandleFunc("POST /settings/llm/profiles/{name}/toggle", s.protected(s.postSettingsLLMProfileToggle))
	mux.HandleFunc("POST /settings/llm/orchestrator", s.protected(s.postSettingsOrchestrator))
	mux.HandleFunc("POST /settings/mfa/enroll", s.protected(s.postMFAEnroll))
	mux.HandleFunc("POST /settings/mfa/activate", s.protected(s.postMFAActivate))
	mux.HandleFunc("POST /settings/mfa/disable", s.protected(s.postMFADisable))

	return s.securityHeaders(mux)
}

// ---- middleware ----

// securityHeaders applies a strict, uniform set of response headers.
func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// Scripts and SSE come only from our own origin; still no inline/eval.
		h.Set("Content-Security-Policy",
			"default-src 'none'; img-src 'self' data:; style-src 'self'; "+
				"script-src 'self'; connect-src 'self'; "+
				"form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "geolocation=(), camera=(), microphone=(), interest-cohort=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if s.Cfg.CookieSecure {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// ctxKey is the type for request-context values.
type ctxKey int

const (
	ctxUser ctxKey = iota
	ctxSession
)

// protected wraps a handler with session authentication and the forced-change /
// MFA gates. Unauthenticated requests redirect to /login.
func (s *Server) protected(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sess, user, ok := s.currentUser(r)
		if !ok {
			redirect(w, r, "/login")
			return
		}
		// CSRF + same-origin on every mutating request.
		if r.Method == http.MethodPost {
			if !s.checkCSRF(r, sess) {
				s.renderError(w, r, http.StatusForbidden, "CSRF validation failed. Reload and try again.")
				return
			}
		}
		path := r.URL.Path
		// Half-authenticated (awaiting TOTP): only the MFA challenge and logout.
		if sess.MFAPending && path != "/mfa" && path != "/logout" {
			redirect(w, r, "/mfa")
			return
		}
		// Must change password: only the change-password page and logout.
		if !sess.MFAPending && user.MustChange && path != "/change-password" && path != "/logout" {
			redirect(w, r, "/change-password")
			return
		}
		ctx := context.WithValue(r.Context(), ctxUser, &user)
		ctx = context.WithValue(ctx, ctxSession, &sess)
		h(w, r.WithContext(ctx))
	}
}

// currentUser resolves the session cookie to a session and user.
func (s *Server) currentUser(r *http.Request) (domain.Session, domain.User, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return domain.Session{}, domain.User{}, false
	}
	sess, err := s.Store.GetSession(r.Context(), webauth.HashToken(c.Value))
	if err != nil {
		return domain.Session{}, domain.User{}, false
	}
	user, err := s.Store.GetUser(r.Context(), sess.UserID)
	if err != nil {
		return domain.Session{}, domain.User{}, false
	}
	return sess, user, true
}

func userFrom(r *http.Request) *domain.User {
	if u, ok := r.Context().Value(ctxUser).(*domain.User); ok {
		return u
	}
	return nil
}

func sessionFrom(r *http.Request) *domain.Session {
	if s, ok := r.Context().Value(ctxSession).(*domain.Session); ok {
		return s
	}
	return nil
}

// checkCSRF enforces the synchronizer token and a same-origin check.
func (s *Server) checkCSRF(r *http.Request, sess domain.Session) bool {
	if err := r.ParseForm(); err != nil {
		return false
	}
	token := r.PostFormValue("csrf")
	if token == "" || !webauth.ConstantTimeEqual(token, sess.CSRFToken) {
		return false
	}
	// Same-origin defense in depth on top of the synchronizer token.
	return sameOriginOK(r)
}

// ---- cookies & sessions ----

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, userID string, mfaPending bool) error {
	raw := webauth.NewToken()
	sess := domain.Session{
		ID:         webauth.HashToken(raw),
		UserID:     userID,
		CSRFToken:  webauth.NewToken(),
		MFAPending: mfaPending,
		ExpiresAt:  time.Now().UTC().Add(sessionTTL),
	}
	if err := s.Store.CreateSession(r.Context(), sess); err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    raw,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.Cfg.CookieSecure,
		SameSite: http.SameSiteLaxMode,
		Expires:  sess.ExpiresAt,
		MaxAge:   int(sessionTTL.Seconds()),
	})
	return nil
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/",
		HttpOnly: true, Secure: s.Cfg.CookieSecure, SameSite: http.SameSiteLaxMode, MaxAge: -1,
	})
}

// ---- helpers ----

func redirect(w http.ResponseWriter, r *http.Request, to string) {
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func funcs() template.FuncMap {
	return template.FuncMap{
		"shortID": func(id string) string {
			if len(id) >= 8 {
				return id[:8]
			}
			return id
		},
		"join":       strings.Join,
		"contains":   strings.Contains,
		"sortSkills": sortedSkills,
		"humanNum":   humanNum,
		"add":        func(a, b int) int { return a + b },
		"sub":        func(a, b int) int { return a - b },
		"mul":        func(a, b int) int { return a * b },
		"hasString": func(xs []string, v string) bool {
			for _, x := range xs {
				if x == v {
					return true
				}
			}
			return false
		},
		"fmtTime": func(t time.Time) string {
			if t.IsZero() {
				return "—"
			}
			return t.UTC().Format("2006-01-02 15:04 MST")
		},
	}
}

// humanNum formats a count compactly: 950, 12.3k, 4.1M.
func humanNum(n int) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1_000_000)
	case n >= 1_000:
		return fmt.Sprintf("%.1fk", float64(n)/1_000)
	default:
		return fmt.Sprintf("%d", n)
	}
}
