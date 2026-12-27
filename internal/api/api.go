// Package api exposes HUITZ over an authenticated JSON HTTP API: engagements
// (companies + scope), tasks and their exploration, findings and assets, the
// approval queue, and the catalog of tools and skills. Tasks run in the engine
// asynchronously; the API starts and inspects them. Every mutating route
// requires a bearer token.
package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/fernandocadena/huitz/internal/brand"
	"github.com/fernandocadena/huitz/internal/config"
	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/engine"
	"github.com/fernandocadena/huitz/internal/mcp"
	"github.com/fernandocadena/huitz/internal/skills"
	"github.com/fernandocadena/huitz/internal/store"
	"github.com/fernandocadena/huitz/internal/tools"
)

// Server wires the HTTP handlers.
type Server struct {
	Store   *store.Store
	Engine  *engine.Engine
	Skills  *skills.Registry
	Cfg     config.Config
	Version string
	token   string
}

// New builds a Server.
func New(st *store.Store, eng *engine.Engine, reg *skills.Registry, cfg config.Config, version string) *Server {
	return &Server{Store: st, Engine: eng, Skills: reg, Cfg: cfg, Version: version, token: cfg.APIToken}
}

// Handler returns the configured HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, map[string]string{"status": "ok"}) })
	mux.HandleFunc("GET /version", s.handleVersion)

	// Companies & scope.
	mux.HandleFunc("POST /api/companies", s.auth(s.createCompany))
	mux.HandleFunc("GET /api/companies", s.auth(s.listCompanies))
	mux.HandleFunc("POST /api/companies/{id}/scope", s.auth(s.needCompanyAPI(s.addScope)))
	mux.HandleFunc("GET /api/companies/{id}/scope", s.auth(s.needCompanyAPI(s.listScope)))
	mux.HandleFunc("DELETE /api/scope/{id}", s.auth(s.deleteScope))
	mux.HandleFunc("GET /api/companies/{id}/assets", s.auth(s.needCompanyAPI(s.listAssets)))
	mux.HandleFunc("GET /api/companies/{id}/findings", s.auth(s.needCompanyAPI(s.listFindings)))
	mux.HandleFunc("GET /api/companies/{id}/report", s.auth(s.needCompanyAPI(s.engagementReport)))
	mux.HandleFunc("POST /api/findings/{id}/retest", s.auth(s.needFindingAPI(s.retestFinding)))
	mux.HandleFunc("GET /api/findings/{id}/retests", s.auth(s.needFindingAPI(s.listRetests)))

	// Tasks.
	mux.HandleFunc("POST /api/tasks", s.auth(s.createTask))
	mux.HandleFunc("GET /api/tasks", s.auth(s.listTasks))
	mux.HandleFunc("GET /api/tasks/{id}", s.auth(s.needTaskAPI(s.getTask)))
	mux.HandleFunc("GET /api/tasks/{id}/intents", s.auth(s.needTaskAPI(s.listIntents)))
	mux.HandleFunc("GET /api/tasks/{id}/commands", s.auth(s.needTaskAPI(s.listCommands)))
	mux.HandleFunc("GET /api/tasks/{id}/audit", s.auth(s.needTaskAPI(s.listAudit)))
	mux.HandleFunc("GET /api/tasks/{id}/approvals", s.auth(s.needTaskAPI(s.listApprovals)))
	mux.HandleFunc("GET /api/tasks/{id}/coverage", s.auth(s.needTaskAPI(s.listCoverage)))
	mux.HandleFunc("GET /api/tasks/{id}/questions", s.auth(s.needTaskAPI(s.listQuestions)))
	mux.HandleFunc("POST /api/questions/{id}/answer", s.auth(s.needQuestionAPI(s.answerQuestion)))
	mux.HandleFunc("GET /api/tasks/{id}/evidence", s.auth(s.needTaskAPI(s.listTaskEvidence)))
	mux.HandleFunc("GET /api/tasks/{id}/oob", s.auth(s.needTaskAPI(s.listTaskOOB)))
	mux.HandleFunc("GET /api/tasks/{id}/directives", s.auth(s.needTaskAPI(s.listDirectives)))
	mux.HandleFunc("POST /api/tasks/{id}/directives", s.auth(s.needTaskAPI(s.postDirectiveAPI)))
	mux.HandleFunc("GET /api/evidence/{id}/content", s.auth(s.getEvidenceContent))

	// Approvals.
	mux.HandleFunc("POST /api/approvals/{id}/decide", s.auth(s.needApprovalAPI(s.decideApproval)))

	// Catalog.
	mux.HandleFunc("GET /api/llm/pool", s.auth(s.llmPool))
	mux.HandleFunc("GET /api/lessons", s.auth(s.listLessons))
	mux.HandleFunc("POST /api/lessons", s.auth(s.upsertLesson))
	mux.HandleFunc("POST /api/lessons/{id}/enable", s.auth(s.enableLesson))
	mux.HandleFunc("GET /api/agents", s.auth(s.listAgents))
	mux.HandleFunc("POST /api/agents", s.auth(s.upsertAgent))
	mux.HandleFunc("GET /api/tools", s.auth(s.listTools))
	mux.HandleFunc("GET /api/skills", s.auth(s.listSkills))

	// MCP (opt-in): a read-only Model Context Protocol endpoint, bearer-auth.
	// Tool execution is never exposed here.
	if s.Cfg.MCPEnabled {
		mcpSrv := &mcp.Server{Store: s.Store, Evidence: s.Engine.Evidence, Version: s.Version}
		mux.HandleFunc("POST /mcp", s.auth(mcpSrv.Handler()))
	}

	return logging(mux)
}

// ---- middleware ----

// principal is the authenticated API caller: either the static admin token
// (user nil, admin true) or a per-user API key (user set, scope = that user).
type principal struct {
	user  *domain.User
	admin bool
}

func (p *principal) ownerID() string {
	if p.user != nil {
		return p.user.ID
	}
	return ""
}

type apiCtxKey int

const ctxPrincipal apiCtxKey = iota

func principalFrom(r *http.Request) *principal {
	if p, ok := r.Context().Value(ctxPrincipal).(*principal); ok {
		return p
	}
	return &principal{admin: true} // defensive: only reachable past auth
}

// auth accepts the static admin token OR a per-user API key ("hz_..."). It
// attaches the resolved principal to the request so handlers apply the caller's
// role and ownership scope, exactly like the web UI.
func (s *Server) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if got == "" {
			writeErr(w, 401, "unauthorized")
			return
		}
		// Static admin token (backward compatible, full access).
		if s.token != "" && subtleEqual(got, s.token) {
			ctx := context.WithValue(r.Context(), ctxPrincipal, &principal{admin: true})
			h(w, r.WithContext(ctx))
			return
		}
		// Per-user API key.
		if strings.HasPrefix(got, "hz_") {
			sum := sha256Hex(got)
			if k, err := s.Store.GetAPIKeyByHash(r.Context(), sum); err == nil {
				if u, err := s.Store.GetUser(r.Context(), k.UserID); err == nil {
					s.Store.TouchAPIKey(r.Context(), k.ID)
					uu := u
					ctx := context.WithValue(r.Context(), ctxPrincipal, &principal{user: &uu, admin: u.IsAdmin()})
					h(w, r.WithContext(ctx))
					return
				}
			}
		}
		writeErr(w, 401, "unauthorized")
	}
}

// --- API authorization: members may only touch their own engagements ---

func (s *Server) canCompany(r *http.Request, companyID string) bool {
	p := principalFrom(r)
	if p.admin {
		return true
	}
	c, err := s.Store.GetCompany(r.Context(), companyID)
	return err == nil && c.OwnerID == p.user.ID
}

func (s *Server) needCompanyAPI(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.canCompany(r, r.PathValue("id")) {
			writeErr(w, 404, "not found")
			return
		}
		h(w, r)
	}
}

func (s *Server) needTaskAPI(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		t, err := s.Store.GetTask(r.Context(), r.PathValue("id"))
		if err != nil || !s.canCompany(r, t.CompanyID) {
			writeErr(w, 404, "not found")
			return
		}
		h(w, r)
	}
}

func (s *Server) needFindingAPI(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f, err := s.Store.GetFinding(r.Context(), r.PathValue("id"))
		if err != nil || !s.canCompany(r, f.CompanyID) {
			writeErr(w, 404, "not found")
			return
		}
		h(w, r)
	}
}

func (s *Server) needApprovalAPI(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ap, err := s.Store.GetApproval(r.Context(), r.PathValue("id"))
		if err != nil {
			writeErr(w, 404, "not found")
			return
		}
		t, err := s.Store.GetTask(r.Context(), ap.TaskID)
		if err != nil || !s.canCompany(r, t.CompanyID) {
			writeErr(w, 404, "not found")
			return
		}
		h(w, r)
	}
}

func (s *Server) needQuestionAPI(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q, err := s.Store.GetQuestion(r.Context(), r.PathValue("id"))
		if err != nil {
			writeErr(w, 404, "not found")
			return
		}
		t, err := s.Store.GetTask(r.Context(), q.TaskID)
		if err != nil || !s.canCompany(r, t.CompanyID) {
			writeErr(w, 404, "not found")
			return
		}
		h(w, r)
	}
}

func logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		slog.Info("http", "method", r.Method, "path", r.URL.Path, "dur", time.Since(start).String())
	})
}

// ---- handlers: meta ----

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"name":       brand.Name,
		"descriptor": brand.Descriptor,
		"tagline":    brand.Tagline,
		"version":    s.Version,
	})
}

// ---- handlers: companies & scope ----

func (s *Server) createCompany(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &in) {
		return
	}
	if strings.TrimSpace(in.Name) == "" {
		writeErr(w, 400, "name is required")
		return
	}
	c, err := s.Store.CreateCompany(r.Context(), in.Name)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// A member's key owns the engagements it creates (admin token leaves it unowned).
	if owner := principalFrom(r).ownerID(); owner != "" {
		_ = s.Store.SetCompanyOwner(r.Context(), c.ID, owner)
		c.OwnerID = owner
	}
	writeJSON(w, 201, c)
}

func (s *Server) listCompanies(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r)
	var cs []domain.Company
	var err error
	if p.admin {
		cs, err = s.Store.ListCompanies(r.Context())
	} else {
		cs, err = s.Store.ListCompaniesByOwner(r.Context(), p.user.ID)
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, cs)
}

func (s *Server) addScope(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind  string `json:"kind"`
		Value string `json:"value"`
		Note  string `json:"note"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.Kind != "domain" && in.Kind != "cidr" {
		writeErr(w, 400, "kind must be domain or cidr")
		return
	}
	if strings.TrimSpace(in.Value) == "" {
		writeErr(w, 400, "value is required")
		return
	}
	rule, err := s.Store.AddScopeRule(r.Context(), r.PathValue("id"), in.Kind, in.Value, in.Note)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 201, rule)
}

func (s *Server) listScope(w http.ResponseWriter, r *http.Request) {
	rules, err := s.Store.ListScopeRules(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rules)
}

func (s *Server) deleteScope(w http.ResponseWriter, r *http.Request) {
	// Resolve the rule to its engagement and gate by ownership.
	rule, err := s.Store.GetScopeRule(r.Context(), r.PathValue("id"))
	if err != nil || !s.canCompany(r, rule.CompanyID) {
		writeErr(w, 404, "not found")
		return
	}
	if err := s.Store.DeleteScopeRule(r.Context(), rule.ID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"status": "deleted"})
}

func (s *Server) listAssets(w http.ResponseWriter, r *http.Request) {
	as, err := s.Store.ListAssets(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, as)
}

func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
	fs, err := s.Store.ListFindings(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, fs)
}

// ---- handlers: tasks ----

func (s *Server) createTask(w http.ResponseWriter, r *http.Request) {
	var in struct {
		CompanyID  string         `json:"company_id"`
		Goal       string         `json:"goal"`
		LLMProfile string         `json:"llm_profile"`
		Skills     []string       `json:"skills"`
		Budget     *domain.Budget `json:"budget"`
		Start      *bool          `json:"start"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.CompanyID == "" || strings.TrimSpace(in.Goal) == "" {
		writeErr(w, 400, "company_id and goal are required")
		return
	}
	if !s.canCompany(r, in.CompanyID) {
		writeErr(w, 404, "not found")
		return
	}
	budget := s.Cfg.DefaultBudget
	if in.Budget != nil {
		budget = *in.Budget
	}
	task, err := s.Store.CreateTask(r.Context(), domain.Task{
		CompanyID: in.CompanyID, Goal: in.Goal, LLMProfile: in.LLMProfile,
		Skills: in.Skills, Budget: budget,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Start the engine asynchronously unless explicitly told not to.
	if in.Start == nil || *in.Start {
		s.startTask(task.ID, in.Skills)
	}
	writeJSON(w, 201, task)
}

// startTask runs the engine loop for a task in the background.
func (s *Server) startTask(taskID string, enabledSkills []string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()
		if err := s.Engine.Run(ctx, taskID, enabledSkills); err != nil {
			slog.Warn("task run ended with error", "task", taskID, "err", err.Error())
		}
	}()
}

func (s *Server) listTasks(w http.ResponseWriter, r *http.Request) {
	ts, err := s.Store.ListTasks(r.Context(), r.URL.Query().Get("company"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Members see only tasks within their own engagements.
	if p := principalFrom(r); !p.admin {
		own, _ := s.Store.ListCompaniesByOwner(r.Context(), p.user.ID)
		mine := make(map[string]bool, len(own))
		for _, c := range own {
			mine[c.ID] = true
		}
		filtered := ts[:0]
		for _, t := range ts {
			if mine[t.CompanyID] {
				filtered = append(filtered, t)
			}
		}
		ts = filtered
	}
	writeJSON(w, 200, ts)
}

func (s *Server) getTask(w http.ResponseWriter, r *http.Request) {
	t, err := s.Store.GetTask(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "task not found")
		return
	}
	writeJSON(w, 200, t)
}

func (s *Server) listIntents(w http.ResponseWriter, r *http.Request) {
	in, err := s.Store.ListIntents(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, in)
}

func (s *Server) listCommands(w http.ResponseWriter, r *http.Request) {
	cs, err := s.Store.ListCommands(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, cs)
}

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	ev, err := s.Store.ListAudit(r.Context(), r.PathValue("id"), 500)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, ev)
}

func (s *Server) listApprovals(w http.ResponseWriter, r *http.Request) {
	onlyPending := r.URL.Query().Get("pending") == "true"
	ap, err := s.Store.ListApprovals(r.Context(), r.PathValue("id"), onlyPending)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, ap)
}

func (s *Server) decideApproval(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Approved bool   `json:"approved"`
		By       string `json:"by"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.By == "" {
		in.By = "operator"
	}
	// Decide (and any resume) runs in the background: the blessed command may
	// take a while, and the HTTP caller should not block on it.
	apprID := r.PathValue("id")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()
		if err := s.Engine.Decide(ctx, apprID, in.Approved, in.By, nil); err != nil {
			slog.Warn("approval decision ended with error", "approval", apprID, "err", err.Error())
		}
	}()
	writeJSON(w, 202, map[string]string{"status": "accepted"})
}

// ---- handlers: catalog ----

func (s *Server) listTools(w http.ResponseWriter, r *http.Request) {
	// Report discovery (installed + resolved path) so operators see which of
	// the host's Kali suite HUITZ can actually drive.
	writeJSON(w, 200, map[string]any{
		"coverage": tools.Survey(),
		"tools":    tools.Discover(),
	})
}

func (s *Server) listSkills(w http.ResponseWriter, r *http.Request) {
	// Return metadata only (not full bodies) to keep the list light.
	type skillMeta struct {
		ID          string   `json:"id"`
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Phase       string   `json:"phase,omitempty"`
		Tags        []string `json:"tags,omitempty"`
		Offensive   bool     `json:"offensive"`
	}
	var out []skillMeta
	for _, sk := range s.Skills.List() {
		out = append(out, skillMeta{sk.ID, sk.Name, sk.Description, sk.Phase, sk.Tags, sk.Offensive})
	}
	writeJSON(w, 200, out)
}

// ---- helpers ----

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeErr(w, 400, "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// subtleEqual is a length-safe constant-time-ish comparison for the token.
func subtleEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := 0; i < len(a); i++ {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

// sha256Hex returns the hex SHA-256 of s (how API keys are stored/looked up).
func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
