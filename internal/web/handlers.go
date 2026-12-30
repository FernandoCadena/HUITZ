package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fernandocadena/huitz/internal/brand"
	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/report"
	"github.com/fernandocadena/huitz/internal/skills"
	"github.com/fernandocadena/huitz/internal/webauth"
)

// view is the data every template receives.
type view struct {
	Title     string
	User      *domain.User
	CSRF      string
	Err       string
	OK        string
	BrandName string
	Tagline   string
	// Refresh, when > 0, emits a meta-refresh so the page auto-reloads every N
	// seconds (used to follow a running task's command output without JS).
	Refresh int
	Nav     *navData
	Lang    string
	Data    any
}

// navData feeds the sidebar: the engagements and most-recent tasks so the
// operator can jump straight to any of them (or its plan graph).
type navData struct {
	// Engagements each carry their own tasks, so the sidebar shows a collapsible
	// dropdown per engagement instead of a flat list of tasks.
	Engagements  []navEngagement
	OpenFindings int
	Pending      int
}

type navEngagement struct {
	ID    string
	Name  string
	Tasks []navTask
}

type navTask struct {
	ID    string
	Goal  string
	State string
}

// buildNav loads the sidebar's engagements + recent tasks. Best-effort: on any
// store error it returns what it has so a page still renders.
func (s *Server) buildNav(ctx context.Context, u *domain.User) *navData {
	n := &navData{}
	companies, _ := s.scopeCompanies(ctx, u)
	var all []domain.Task
	for _, c := range companies {
		ts, _ := s.Store.ListTasks(ctx, c.ID)
		all = append(all, ts...)
		// newest-first within the engagement, cap per engagement
		sort.Slice(ts, func(i, j int) bool { return ts[i].CreatedAt.After(ts[j].CreatedAt) })
		eng := navEngagement{ID: c.ID, Name: c.Name}
		for i, t := range ts {
			if i >= 10 {
				break
			}
			eng.Tasks = append(eng.Tasks, navTask{ID: t.ID, Goal: t.Goal, State: string(t.State)})
		}
		n.Engagements = append(n.Engagements, eng)
	}
	// Counts for sidebar badges: open findings across all engagements, and
	// operator approvals waiting on a decision.
	for _, c := range companies {
		fs, _ := s.Store.ListFindings(ctx, c.ID)
		for _, f := range fs {
			if f.State != domain.FindingResolved && f.State != domain.FindingRejected {
				n.OpenFindings++
			}
		}
	}
	if u.IsAdmin() {
		if pending, _ := s.Store.ListApprovals(ctx, "", true); len(pending) > 0 {
			n.Pending = len(pending)
		}
	} else {
		for _, t := range all {
			if ap, _ := s.Store.ListApprovals(ctx, t.ID, true); len(ap) > 0 {
				n.Pending += len(ap)
			}
		}
	}
	return n
}

// findingRow is one finding in the global findings list, with its engagement.
type findingRow struct {
	domain.Finding
	CompanyName string
}

// engagementFindings groups one engagement's findings for the grouped view.
type engagementFindings struct {
	CompanyID   string
	CompanyName string
	Findings    []findingRow
	Counts      map[string]int // severity → count within this engagement
}

type findingsListData struct {
	Groups []engagementFindings
	Counts map[string]int // global severity → count (for the legend)
	Total  int
}

// getFindings lists findings grouped into a container per engagement (not mixed),
// each engagement's own findings sorted most-severe first.
func (s *Server) getFindings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	companies, _ := s.scopeCompanies(ctx, userFrom(r))
	sevRank := map[domain.Severity]int{
		domain.SevCritical: 0, domain.SevHigh: 1, domain.SevMedium: 2, domain.SevLow: 3, domain.SevInfo: 4,
	}
	global := map[string]int{}
	total := 0
	var groups []engagementFindings
	for _, c := range companies {
		fs, _ := s.Store.ListFindings(ctx, c.ID)
		if len(fs) == 0 {
			continue // only show engagements that actually have findings
		}
		g := engagementFindings{CompanyID: c.ID, CompanyName: c.Name, Counts: map[string]int{}}
		for _, f := range fs {
			g.Findings = append(g.Findings, findingRow{Finding: f, CompanyName: c.Name})
			g.Counts[string(f.Severity)]++
			global[string(f.Severity)]++
			total++
		}
		sort.Slice(g.Findings, func(i, j int) bool {
			if sevRank[g.Findings[i].Severity] != sevRank[g.Findings[j].Severity] {
				return sevRank[g.Findings[i].Severity] < sevRank[g.Findings[j].Severity]
			}
			return g.Findings[i].CreatedAt.After(g.Findings[j].CreatedAt)
		})
		groups = append(groups, g)
	}
	s.render(w, r, "findings", view{Title: "Findings", Data: findingsListData{Groups: groups, Counts: global, Total: total}})
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, name string, v view) {
	if u := userFrom(r); u != nil && v.User == nil {
		v.User = u
	}
	if sess := sessionFrom(r); sess != nil && v.CSRF == "" {
		v.CSRF = sess.CSRFToken
	}
	v.BrandName = brand.Name
	v.Tagline = brand.Descriptor
	// Resolve UI language; an explicit ?lang= is remembered in a cookie.
	v.Lang = langFrom(r)
	if q := r.URL.Query().Get("lang"); q == "es" || q == "en" {
		http.SetCookie(w, &http.Cookie{Name: langCookie, Value: q, Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode})
	}
	if v.User != nil && v.Nav == nil {
		v.Nav = s.buildNav(r.Context(), v.User)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, name, v); err != nil {
		slog.Error("template render failed", "tmpl", name, "err", err.Error())
	}
}

func (s *Server) renderError(w http.ResponseWriter, r *http.Request, code int, msg string) {
	w.WriteHeader(code)
	s.render(w, r, "error", view{Title: "Error", Err: msg})
}

// ---- login CSRF (pre-session, double-submit cookie) ----

const loginCSRFCookie = "huitz_lcsrf"

func (s *Server) issueLoginCSRF(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(loginCSRFCookie); err == nil && len(c.Value) >= 32 {
		return c.Value
	}
	tok := webauth.NewToken()
	http.SetCookie(w, &http.Cookie{
		Name: loginCSRFCookie, Value: tok, Path: "/login",
		HttpOnly: true, Secure: s.Cfg.CookieSecure, SameSite: http.SameSiteLaxMode,
		MaxAge: 600,
	})
	return tok
}

func (s *Server) checkLoginCSRF(r *http.Request) bool {
	c, err := r.Cookie(loginCSRFCookie)
	if err != nil || c.Value == "" {
		return false
	}
	if err := r.ParseForm(); err != nil {
		return false
	}
	if !webauth.ConstantTimeEqual(r.PostFormValue("csrf"), c.Value) {
		return false
	}
	return sameOriginOK(r)
}

// sameOriginOK is a defense-in-depth check on top of the CSRF token. When the
// browser sends an Origin it must match this host. A missing Origin, or the
// opaque value "null" (which Chromium emits under a strict no-referrer policy),
// carries no origin to compare, so the token alone governs — it is sufficient
// on its own, since a foreign origin can neither read nor set our cookies.
func sameOriginOK(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" || origin == "null" {
		return true
	}
	return strings.HasSuffix(origin, "://"+r.Host)
}

// ---- auth handlers ----

func (s *Server) getLogin(w http.ResponseWriter, r *http.Request) {
	// Already authenticated? Go home.
	if _, _, ok := s.currentUser(r); ok {
		redirect(w, r, "/")
		return
	}
	tok := s.issueLoginCSRF(w, r)
	s.render(w, r, "login", view{Title: "Sign in", CSRF: tok})
}

func (s *Server) postLogin(w http.ResponseWriter, r *http.Request) {
	if !s.checkLoginCSRF(r) {
		s.renderError(w, r, http.StatusForbidden, "CSRF validation failed. Reload the login page and try again.")
		return
	}
	username := strings.TrimSpace(r.PostFormValue("username"))
	password := r.PostFormValue("password")
	fail := func() {
		// Uniform message + constant-ish path: never reveal which half was wrong.
		tok := s.issueLoginCSRF(w, r)
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, r, "login", view{Title: "Sign in", CSRF: tok, Err: "Invalid credentials."})
	}

	user, err := s.Store.GetUserByUsername(r.Context(), username)
	if err != nil {
		// Spend work on a dummy hash to blunt username enumeration by timing.
		_ = webauth.VerifyPassword("$2a$12$0000000000000000000000000000000000000000000000000000x", password)
		fail()
		return
	}
	if user.LockedUntil != nil && user.LockedUntil.After(time.Now()) {
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, r, "login", view{Title: "Sign in", CSRF: s.issueLoginCSRF(w, r),
			Err: "Account temporarily locked after repeated failures. Try again later."})
		return
	}
	if !webauth.VerifyPassword(user.PasswordHash, password) {
		_ = s.Store.RecordLoginFailure(r.Context(), user.ID, lockThreshold, lockDuration)
		fail()
		return
	}
	_ = s.Store.ClearLoginFailures(r.Context(), user.ID)

	// Clear the login CSRF cookie now that it is spent.
	http.SetCookie(w, &http.Cookie{Name: loginCSRFCookie, Value: "", Path: "/login", MaxAge: -1})

	if err := s.startSession(w, r, user.ID, user.MFAEnabled); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not start session.")
		return
	}
	switch {
	case user.MFAEnabled:
		redirect(w, r, "/mfa")
	case user.MustChange:
		redirect(w, r, "/change-password")
	default:
		redirect(w, r, "/")
	}
}

func (s *Server) postLogout(w http.ResponseWriter, r *http.Request) {
	if sess := sessionFrom(r); sess != nil {
		_ = s.Store.DeleteSession(r.Context(), sess.ID)
	}
	s.clearSessionCookie(w)
	redirect(w, r, "/login")
}

func (s *Server) getMFAChallenge(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "mfa", view{Title: "Two-factor"})
}

func (s *Server) postMFAChallenge(w http.ResponseWriter, r *http.Request) {
	user := userFrom(r)
	sess := sessionFrom(r)
	code := strings.TrimSpace(r.PostFormValue("code"))
	if !webauth.VerifyTOTP(user.MFASecret, code) {
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, r, "mfa", view{Title: "Two-factor", Err: "Invalid code."})
		return
	}
	_ = s.Store.ClearSessionMFAPending(r.Context(), sess.ID)
	if user.MustChange {
		redirect(w, r, "/change-password")
		return
	}
	redirect(w, r, "/")
}

func (s *Server) getChangePassword(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "change_password", view{Title: "Change password"})
}

func (s *Server) postChangePassword(w http.ResponseWriter, r *http.Request) {
	user := userFrom(r)
	np := r.PostFormValue("new_password")
	cp := r.PostFormValue("confirm_password")
	if np != cp {
		s.render(w, r, "change_password", view{Title: "Change password", Err: "Passwords do not match."})
		return
	}
	if msg := webauth.PasswordPolicy(np, user.Username); msg != "" {
		s.render(w, r, "change_password", view{Title: "Change password", Err: msg})
		return
	}
	hash, err := webauth.HashPassword(np)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not hash password.")
		return
	}
	if err := s.Store.SetPassword(r.Context(), user.ID, hash); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not update password.")
		return
	}
	// Invalidate every session (including this one) then mint a fresh, fully
	// authenticated session so other devices are logged out.
	_ = s.Store.DeleteUserSessions(r.Context(), user.ID)
	if err := s.startSession(w, r, user.ID, false); err != nil {
		s.clearSessionCookie(w)
		redirect(w, r, "/login")
		return
	}
	redirect(w, r, "/")
}

// ---- app handlers ----

type dashboardData struct {
	Companies        []domain.Company
	Tasks            []domain.Task
	Findings         []domain.Finding
	SevCount         map[string]int
	Skills           []skills.Skill
	Agents           []domain.AgentProfile
	Lessons          []domain.Lesson
	PendingApprovals int
	Stats            statsData
	Active           []activeTaskView
	Engagements      []engagementCard
	RecentIntel      []intelView
}

// intelView is one background CVE/exploit research result (a tentative conclusion)
// surfaced on the dashboard so the operator sees the research stream.
type intelView struct {
	TaskID    string
	Company   string
	Statement string
	Kind      string // "web" or "exploit-db"
	When      string
}

// engagementCard groups an engagement with its own tasks for the dashboard's
// engagement-centric layout (tasks nested under the engagement they belong to).
type engagementCard struct {
	Company  domain.Company
	Tasks    []domain.Task // most recent first, capped
	TaskN    int           // total task count
	Running  int           // tasks currently running/blocked/paused
	Findings int           // findings in this engagement
}

// activeTaskView summarizes a running/blocked/paused task for the dashboard's
// engine-health strip: its latest model activity and whether it looks stuck.
type activeTaskView struct {
	ID      string
	Goal    string
	Company string
	State   string
	Phase   string
	LastLLM string
	AgoSecs int
	Stuck   bool
}

// statsData aggregates engagement activity for the dashboard.
type statsData struct {
	Tasks      int
	Tokens     int
	ToolCalls  int
	Turns      int
	TaskStates map[string]int
	Footholds  int    // tasks that reached a foothold
	Foothold   string // median time-to-foothold, human-readable ("—" if none)
	Intel      int    // background CVE/exploit intel items gathered
}

// cveIntelKind classifies a conclusion statement as background CVE research, or
// returns "" when it is an ordinary conclusion. These prefixes are written by the
// engine's autoWebCVE / lookupExploits research.
func cveIntelKind(stmt string) string {
	switch {
	case strings.HasPrefix(stmt, "Web intel for "):
		return "web"
	case strings.HasPrefix(stmt, "Exploit-DB candidate "):
		return "exploit-db"
	}
	return ""
}

// footholdDur is the time-to-foothold for a task ("" if not reached).
func footholdDur(t domain.Task) string {
	if t.FootholdAt.IsZero() || t.CreatedAt.IsZero() || t.FootholdAt.Before(t.CreatedAt) {
		return ""
	}
	return t.FootholdAt.Sub(t.CreatedAt).Round(time.Second).String()
}

// scopeCompanies returns the engagements the user may see (admins: all; members:
// their own) and a membership set for filtering tasks/findings.
func (s *Server) scopeCompanies(ctx context.Context, u *domain.User) ([]domain.Company, map[string]bool) {
	var companies []domain.Company
	if u.IsAdmin() {
		companies, _ = s.Store.ListCompanies(ctx)
	} else {
		companies, _ = s.Store.ListCompaniesByOwner(ctx, u.ID)
	}
	ids := make(map[string]bool, len(companies))
	for _, c := range companies {
		ids[c.ID] = true
	}
	return companies, ids
}

// authCompany loads an engagement and reports whether the user may access it.
func (s *Server) authCompany(ctx context.Context, u *domain.User, id string) (domain.Company, bool) {
	c, err := s.Store.GetCompany(ctx, id)
	if err != nil {
		return c, false
	}
	return c, u.IsAdmin() || c.OwnerID == u.ID
}

// needCompany / needTask / needFinding are authorization wrappers for routes with
// an {id}: they 404 for a member who does not own the targeted engagement, so one
// member can never read or act on another's engagement, tasks or findings.
// requireAdmin gates admin-only routes (user management, global approve-all).
func (s *Server) requireAdmin(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if u := userFrom(r); u == nil || !u.IsAdmin() {
			s.renderError(w, r, http.StatusForbidden, "Admins only.")
			return
		}
		h(w, r)
	}
}

func (s *Server) needCompany(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.authCompany(r.Context(), userFrom(r), r.PathValue("id")); !ok {
			s.renderError(w, r, http.StatusNotFound, "Engagement not found.")
			return
		}
		h(w, r)
	}
}

func (s *Server) needTask(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if _, ok := s.authTask(r.Context(), userFrom(r), r.PathValue("id")); !ok {
			s.renderError(w, r, http.StatusNotFound, "Task not found.")
			return
		}
		h(w, r)
	}
}

func (s *Server) needFinding(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u := userFrom(r)
		f, err := s.Store.GetFinding(r.Context(), r.PathValue("id"))
		if err != nil {
			s.renderError(w, r, http.StatusNotFound, "Finding not found.")
			return
		}
		if _, ok := s.authCompany(r.Context(), u, f.CompanyID); !ok {
			s.renderError(w, r, http.StatusNotFound, "Finding not found.")
			return
		}
		h(w, r)
	}
}

// authTask loads a task and reports whether the user may access it (via its
// owning engagement).
func (s *Server) authTask(ctx context.Context, u *domain.User, id string) (domain.Task, bool) {
	t, err := s.Store.GetTask(ctx, id)
	if err != nil {
		return t, false
	}
	if u.IsAdmin() {
		return t, true
	}
	c, err := s.Store.GetCompany(ctx, t.CompanyID)
	return t, err == nil && c.OwnerID == u.ID
}

func (s *Server) getDashboard(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := userFrom(r)
	companies, visible := s.scopeCompanies(ctx, u)
	allTasks, _ := s.Store.ListTasks(ctx, "")
	allFindings, _ := s.Store.ListFindings(ctx, "")
	// Members see only tasks/findings within their own engagements.
	tasks := allTasks
	findings := allFindings
	if !u.IsAdmin() {
		tasks = tasks[:0]
		for _, t := range allTasks {
			if visible[t.CompanyID] {
				tasks = append(tasks, t)
			}
		}
		findings = findings[:0]
		for _, f := range allFindings {
			if visible[f.CompanyID] {
				findings = append(findings, f)
			}
		}
	}
	sev := map[string]int{}
	for _, f := range findings {
		sev[string(f.Severity)]++
	}
	// Aggregate spend + task states across ALL tasks (before truncating the list
	// shown on the page).
	stats := statsData{TaskStates: map[string]int{}}
	stats.Tasks = len(tasks)
	var footholdSecs []int
	for _, t := range tasks {
		stats.Tokens += t.Spent.Tokens
		stats.ToolCalls += t.Spent.ToolCalls
		stats.Turns += t.Spent.Turns
		stats.TaskStates[string(t.State)]++
		if !t.FootholdAt.IsZero() && !t.CreatedAt.IsZero() && t.FootholdAt.After(t.CreatedAt) {
			footholdSecs = append(footholdSecs, int(t.FootholdAt.Sub(t.CreatedAt).Seconds()))
		}
	}
	stats.Footholds = len(footholdSecs)
	stats.Foothold = "—"
	if len(footholdSecs) > 0 {
		sort.Ints(footholdSecs)
		med := footholdSecs[len(footholdSecs)/2]
		stats.Foothold = (time.Duration(med) * time.Second).String()
	}
	// Engine-health strip: for each active task, surface its latest model activity
	// and flag a stall — so the operator spots a stuck run without opening it.
	cname := map[string]string{}
	for _, c := range companies {
		cname[c.ID] = c.Name
	}
	var active []activeTaskView
	for _, t := range tasks {
		if t.State != domain.TaskRunning && t.State != domain.TaskBlocked && t.State != domain.TaskPaused {
			continue
		}
		au, _ := s.Store.ListAudit(ctx, t.ID, 60)
		_, waiting, waitSecs, last := buildLLMActivity(au, t.State)
		ago := waitSecs
		if !waiting {
			for _, a := range au {
				if strings.HasPrefix(a.Kind, "llm.") {
					ago = int(time.Since(a.At).Seconds())
					break
				}
			}
		}
		active = append(active, activeTaskView{
			ID: t.ID, Goal: t.Goal, Company: cname[t.CompanyID], State: string(t.State),
			Phase: string(t.Phase), LastLLM: last, AgoSecs: ago, Stuck: waiting && waitSecs > 90,
		})
		if len(active) >= 12 {
			break
		}
	}

	// Engagement-centric layout: nest each engagement's own tasks under it.
	byCompanyTasks := map[string][]domain.Task{}
	for _, t := range tasks {
		byCompanyTasks[t.CompanyID] = append(byCompanyTasks[t.CompanyID], t)
	}
	findingsByCompany := map[string]int{}
	for _, f := range findings {
		findingsByCompany[f.CompanyID]++
	}
	var cards []engagementCard
	for _, c := range companies {
		ts := byCompanyTasks[c.ID]
		sort.Slice(ts, func(i, j int) bool { return ts[i].CreatedAt.After(ts[j].CreatedAt) })
		running := 0
		for _, t := range ts {
			if t.State == domain.TaskRunning || t.State == domain.TaskBlocked || t.State == domain.TaskPaused {
				running++
			}
		}
		shown := ts
		if len(shown) > 5 {
			shown = shown[:5]
		}
		cards = append(cards, engagementCard{
			Company: c, Tasks: shown, TaskN: len(ts), Running: running, Findings: findingsByCompany[c.ID],
		})
	}

	// Background CVE/exploit research stream: count intel items and surface the most
	// recent few so the operator sees fingerprint→version→CVE research as it lands.
	var intel []intelView
	for _, c := range companies {
		concls, _ := s.Store.ListConclusionsForCompany(ctx, c.ID)
		for _, cc := range concls {
			kind := cveIntelKind(cc.Statement)
			if kind == "" {
				continue
			}
			stats.Intel++
			intel = append(intel, intelView{
				TaskID: cc.TaskID, Company: cname[cc.CompanyID], Statement: cc.Statement,
				Kind: kind, When: cc.CreatedAt.Format("15:04"),
			})
		}
	}
	sort.Slice(intel, func(i, j int) bool { return intel[i].When > intel[j].When })
	if len(intel) > 10 {
		intel = intel[:10]
	}

	if len(tasks) > 10 {
		tasks = tasks[:10]
	}
	agents, _ := s.Store.ListAgents(ctx)
	lessons, _ := s.Store.ListLessons(ctx, false)
	pending, _ := s.Store.ListApprovals(ctx, "", true)
	refresh := 0
	if len(active) > 0 {
		refresh = 10 // keep the health strip fresh while work is in flight
	}
	s.render(w, r, "dashboard", view{Title: "Dashboard", Refresh: refresh, Data: dashboardData{
		Companies: companies, Tasks: tasks, Findings: findings, SevCount: sev,
		Skills: s.Skills.List(), Agents: agents, Lessons: lessons,
		PendingApprovals: len(pending), Stats: stats, Active: active, Engagements: cards,
		RecentIntel: intel,
	}})
}

func (s *Server) postCompany(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" {
		s.renderError(w, r, http.StatusBadRequest, "Company name is required.")
		return
	}
	c, err := s.Store.CreateCompany(r.Context(), name)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	// The creator owns the engagement (members see only their own).
	if u := userFrom(r); u != nil {
		_ = s.Store.SetCompanyOwner(r.Context(), c.ID, u.ID)
	}
	redirect(w, r, "/companies/"+c.ID)
}

// postCompanySource sets (or clears) an engagement's authorized source tree for
// the optional SAST code-review pass.
func (s *Server) postCompanySource(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.authCompany(r.Context(), userFrom(r), id); !ok {
		s.renderError(w, r, http.StatusNotFound, "Engagement not found.")
		return
	}
	dir := strings.TrimSpace(r.PostFormValue("source_dir"))
	if err := s.Store.SetCompanySourceDir(r.Context(), id, dir); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not save the source directory.")
		return
	}
	redirect(w, r, "/companies/"+id)
}

// postCompanyAuth sets (or clears) an engagement's authentication so the agent can
// test the surface behind the login. Sensitive engagement data, stored locally.
func (s *Server) postCompanyAuth(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.authCompany(r.Context(), userFrom(r), id); !ok {
		s.renderError(w, r, http.StatusNotFound, "Engagement not found.")
		return
	}
	auth := &domain.AuthConfig{
		LoginURL:      strings.TrimSpace(r.PostFormValue("login_url")),
		Username:      strings.TrimSpace(r.PostFormValue("username")),
		Password:      r.PostFormValue("password"),
		Cookie:        strings.TrimSpace(r.PostFormValue("cookie")),
		Header:        strings.TrimSpace(r.PostFormValue("header")),
		LoggedInCheck: strings.TrimSpace(r.PostFormValue("logged_in_check")),
	}
	if err := s.Store.SetCompanyAuth(r.Context(), id, auth); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not save the authentication.")
		return
	}
	redirect(w, r, "/companies/"+id)
}

type companyData struct {
	Company  domain.Company
	Scope    []domain.ScopeRule
	Assets   []domain.Asset
	Tasks    []domain.Task
	Findings []domain.Finding
	Skills   []skills.Skill
	Agents   []domain.AgentProfile
	// Loot aggregates credentials/secrets/paths harvested across all of the
	// engagement's tasks, so the operator can reuse them and include them in the
	// report without opening each task.
	Loot []lootView
}

// lootView is one loot item with the task it came from, for the engagement view.
type lootView struct {
	domain.Loot
	TaskID string
}

func (s *Server) getCompany(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	c, ok := s.authCompany(ctx, userFrom(r), id)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Engagement not found.")
		return
	}
	scope, _ := s.Store.ListScopeRules(ctx, id)
	assets, _ := s.Store.ListAssets(ctx, id)
	tasks, _ := s.Store.ListTasks(ctx, id)
	findings, _ := s.Store.ListFindings(ctx, id)
	agents, _ := s.Store.ListAgents(ctx)
	// Aggregate loot across the engagement's tasks for a single credentials/secrets
	// view (newest tasks first, bounded).
	var loot []lootView
	for _, t := range tasks {
		ls, _ := s.Store.ListLoot(ctx, t.ID)
		for _, l := range ls {
			loot = append(loot, lootView{Loot: l, TaskID: t.ID})
			if len(loot) >= 200 {
				break
			}
		}
		if len(loot) >= 200 {
			break
		}
	}
	s.render(w, r, "company", view{Title: c.Name, Data: companyData{
		Company: c, Scope: scope, Assets: assets, Tasks: tasks, Findings: findings,
		Skills: s.Skills.List(), Agents: agents, Loot: loot,
	}})
}

func (s *Server) postScope(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	if _, ok := s.authCompany(ctx, userFrom(r), id); !ok {
		s.renderError(w, r, http.StatusNotFound, "Engagement not found.")
		return
	}
	kind := strings.TrimSpace(r.PostFormValue("kind"))
	value := strings.TrimSpace(r.PostFormValue("value"))
	note := strings.TrimSpace(r.PostFormValue("note"))
	if kind != "domain" && kind != "cidr" {
		s.renderError(w, r, http.StatusBadRequest, "Scope kind must be domain or cidr.")
		return
	}
	if value == "" {
		s.renderError(w, r, http.StatusBadRequest, "Scope value is required.")
		return
	}
	if _, err := s.Store.AddScopeRule(ctx, id, kind, value, note); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	redirect(w, r, "/companies/"+id)
}

// postDeleteScope removes one authorized-scope rule from an engagement.
func (s *Server) postDeleteScope(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	// Gate by engagement ownership: resolve the rule to its company.
	rule, err := s.Store.GetScopeRule(r.Context(), id)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "Scope rule not found.")
		return
	}
	if _, ok := s.authCompany(r.Context(), userFrom(r), rule.CompanyID); !ok {
		s.renderError(w, r, http.StatusNotFound, "Scope rule not found.")
		return
	}
	back := strings.TrimSpace(r.PostFormValue("company_id"))
	if err := s.Store.DeleteScopeRule(r.Context(), id); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	if back != "" {
		redirect(w, r, "/companies/"+back)
		return
	}
	redirect(w, r, "/")
}

// postDeleteCompany deletes an engagement and everything under it (tasks,
// findings, evidence, scope). Irreversible.
func (s *Server) postDeleteCompany(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Engine.DeleteCompany(r.Context(), id); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not delete engagement: "+err.Error())
		return
	}
	redirect(w, r, "/")
}

// postCancelTask stops a running or blocked task without deleting it.
func (s *Server) postCancelTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Engine.CancelTask(r.Context(), id); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not cancel task: "+err.Error())
		return
	}
	redirect(w, r, "/tasks/"+id)
}

// postDeleteTask deletes a task and its rows, evidence and working directory.
func (s *Server) postDeleteTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	back := strings.TrimSpace(r.PostFormValue("company_id"))
	if err := s.Engine.DeleteTask(r.Context(), id); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not delete task: "+err.Error())
		return
	}
	if back != "" {
		redirect(w, r, "/companies/"+back)
		return
	}
	redirect(w, r, "/")
}

func (s *Server) postTask(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	companyID := strings.TrimSpace(r.PostFormValue("company_id"))
	goal := strings.TrimSpace(r.PostFormValue("goal"))
	if companyID == "" || goal == "" {
		s.renderError(w, r, http.StatusBadRequest, "Engagement and goal are required.")
		return
	}
	if _, ok := s.authCompany(ctx, userFrom(r), companyID); !ok {
		s.renderError(w, r, http.StatusNotFound, "Engagement not found.")
		return
	}
	// A task cannot run without scope: refuse early with a clear message.
	if rules, _ := s.Store.ListScopeRules(ctx, companyID); len(rules) == 0 {
		s.renderError(w, r, http.StatusBadRequest,
			"This engagement has no authorized scope yet. Add at least one in-scope domain or CIDR before launching a task.")
		return
	}
	selSkills := r.PostForm["skills"]
	// Default to ALL available skills when the operator selects none, so the agent
	// always has its methodology/playbooks instead of running "skills: none".
	if len(selSkills) == 0 {
		for _, sk := range s.Skills.List() {
			selSkills = append(selSkills, sk.ID)
		}
	}
	// Optional per-task budget overrides (blank = the configured default).
	budget := s.Cfg.DefaultBudget
	if v, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("budget_turns"))); err == nil && v > 0 {
		budget.Turns = v
	}
	if v, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue("budget_tool_calls"))); err == nil && v > 0 {
		budget.ToolCalls = v
	}
	// Optional SAST pre-pass. The source tree belongs to the ENGAGEMENT; the task
	// form offers a toggle to enable the code review for this task. When enabled
	// (and the engagement has a source dir), the task starts in the code-review
	// phase: scan the code, validate findings dynamically, then the normal flow.
	sourceDir := ""
	phase := domain.Phase("")
	if r.PostFormValue("run_sast") == "1" {
		if company, _ := s.Store.GetCompany(ctx, companyID); company.SourceDir != "" {
			sourceDir = company.SourceDir
			phase = domain.PhaseCodeReview
		}
	}
	task, err := s.Store.CreateTask(ctx, domain.Task{
		CompanyID:    companyID,
		Goal:         goal,
		LLMProfile:   strings.TrimSpace(r.PostFormValue("llm_profile")),
		AgentProfile: strings.TrimSpace(r.PostFormValue("agent_profile")),
		Skills:       selSkills,
		Budget:       budget,
		SourceDir:    sourceDir,
		Phase:        phase,
		// Start with auto-approve on when the operator ticked the box, so the run
		// never pauses for sign-off.
		AutoApprove:       r.PostFormValue("auto_approve") == "1",
		SkipScopePrecheck: r.PostFormValue("skip_scope_precheck") == "1",
	})
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	s.startTask(task.ID, selSkills)
	redirect(w, r, "/tasks/"+task.ID)
}

// startTask runs the engine loop for a task in the background.
func (s *Server) startTask(taskID string, enabledSkills []string) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()
		if err := s.Engine.Run(ctx, taskID, enabledSkills); err != nil {
			slog.Warn("web: task run ended with error", "task", taskID, "err", err.Error())
		}
	}()
}

type taskData struct {
	Task                domain.Task
	Company             domain.Company
	Intents             []domain.Intent
	Commands            []domain.Command
	Findings            []domain.Finding
	FindingsSAST        []domain.Finding
	FindingsDAST        []domain.Finding
	Approvals           []domain.Approval
	Audit               []domain.AuditEvent
	Evidence            []domain.Evidence
	EvTotal             int
	EvOK                bool
	EvProblem           string
	Retests             map[string][]domain.Retest
	Coverage            []domain.CoverageItem
	Questions           []domain.Question
	OOB                 []domain.OOBInteraction
	Directives          []domain.Directive
	Conclusions         []domain.Conclusion
	Transitions         []domain.PhaseTransition
	HasPendingApprovals bool
	// LLMActivity is the recent model traffic (llm.* events), newest first, so the
	// operator can watch what the engine is sending/receiving and spot a stall.
	LLMActivity []domain.AuditEvent
	// LLMWaiting is set when the newest LLM event is a request with no reply yet
	// (a call in flight); LLMWaitSecs is how long it has been waiting.
	LLMWaiting  bool
	LLMWaitSecs int
	LLMLast     string // human summary of the latest LLM event
	// ConsoleTail is the recent command history, server-rendered into the live
	// console so a page refresh does not blank it (the SSE stream only carries new
	// output). Oldest-first so it reads like a terminal.
	ConsoleTail []domain.Command
	DeadEnds    []domain.DeadEnd
	Loot        []domain.Loot
	Chain       []domain.ChainStep
	FootholdDur string // time from task start to foothold ("" if not reached)
	// NextPhase is the phase the "force advance" button would move to ("" at the
	// last phase); NextPhaseLabel is its human label.
	NextPhase      string
	NextPhaseLabel string
}

// buildLLMActivity extracts the recent model traffic from the audit log and
// decides whether a call looks stuck (a request with no response while the task
// is still running).
func buildLLMActivity(audit []domain.AuditEvent, taskState domain.TaskState) (acts []domain.AuditEvent, waiting bool, waitSecs int, last string) {
	for _, a := range audit {
		if strings.HasPrefix(a.Kind, "llm.") {
			acts = append(acts, a)
		}
	}
	// audit comes newest-first from the store; the first llm.* is the latest.
	if len(acts) == 0 {
		return acts, false, 0, ""
	}
	latest := acts[0]
	last = latest.Message
	if len(acts) > 40 {
		acts = acts[:40]
	}
	if latest.Kind == "llm.request" && taskState == domain.TaskRunning {
		waiting = true
		waitSecs = int(time.Since(latest.At).Seconds())
	}
	return acts, waiting, waitSecs, last
}

func (s *Server) getTask(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	t, ok := s.authTask(ctx, userFrom(r), id)
	if !ok {
		s.renderError(w, r, http.StatusNotFound, "Task not found.")
		return
	}
	company, _ := s.Store.GetCompany(ctx, t.CompanyID)
	intents, _ := s.Store.ListIntents(ctx, id)
	commands, _ := s.Store.ListCommands(ctx, id)
	findings, _ := s.Store.ListFindings(ctx, t.CompanyID)
	approvals, _ := s.Store.ListApprovals(ctx, id, false)
	hasPending := false
	for _, a := range approvals {
		if a.State == domain.ApprovalPending {
			hasPending = true
			break
		}
	}
	audit, _ := s.Store.ListAudit(ctx, id, 200)
	// findings for this task only, split into SAST (static) and DAST (dynamic).
	var tf, tfSAST, tfDAST []domain.Finding
	for _, f := range findings {
		if f.TaskID == id {
			tf = append(tf, f)
			if f.Kind == domain.FindingSAST {
				tfSAST = append(tfSAST, f)
			} else {
				tfDAST = append(tfDAST, f)
			}
		}
	}
	ev, _ := s.Store.ListEvidence(ctx, id)
	evOK := true
	evProblem := ""
	if led := s.Engine.Evidence; led != nil && len(ev) > 0 {
		if rep, verr := led.Verify(ctx, id); verr == nil {
			evOK = rep.OK
			if !rep.OK && len(rep.Problems) > 0 {
				evProblem = rep.Problems[0]
			}
		}
	}
	// Keep the panel short: show the most recent records, newest first, with a
	// total count. The full ledger stays available via the API/report.
	evTotal := len(ev)
	for i, j := 0, len(ev)-1; i < j; i, j = i+1, j-1 {
		ev[i], ev[j] = ev[j], ev[i]
	}
	const evShown = 100
	if len(ev) > evShown {
		ev = ev[:evShown]
	}
	retests := map[string][]domain.Retest{}
	for _, f := range tf {
		if rs, _ := s.Store.ListRetests(ctx, f.ID); len(rs) > 0 {
			retests[f.ID] = rs
		}
	}
	curPhase := t.Phase
	if curPhase == "" {
		curPhase = domain.PhaseRecon
	}
	nextPhase := domain.NextPhase(curPhase)
	nextPhaseLabel := ""
	if nextPhase != "" {
		nextPhaseLabel = domain.PhaseLabel(nextPhase)
	}
	coverage, _ := s.Store.ListCoverage(ctx, id)
	deadEnds, _ := s.Store.ListDeadEnds(ctx, id)
	loot, _ := s.Store.ListLoot(ctx, id)
	chain, _ := s.Store.ListChain(ctx, id)
	questions, _ := s.Store.ListQuestions(ctx, id, false)
	oobs, _ := s.Store.ListOOBInteractions(ctx, id)
	directives, _ := s.Store.ListDirectives(ctx, id, false)
	conclusions, _ := s.Store.ListConclusions(ctx, id)
	transitions, _ := s.Store.ListPhaseTransitions(ctx, id)
	// Newest truths first for the panel.
	for i, j := 0, len(conclusions)-1; i < j; i, j = i+1, j-1 {
		conclusions[i], conclusions[j] = conclusions[j], conclusions[i]
	}
	// Show newest commands first so the latest activity is on top while running.
	for i, j := 0, len(commands)-1; i < j; i, j = i+1, j-1 {
		commands[i], commands[j] = commands[j], commands[i]
	}
	// Auto-refresh while the task is active so the operator follows command
	// output live (no JS; a meta-refresh under the strict CSP).
	refresh := 0
	switch t.State {
	case domain.TaskRunning, domain.TaskPending:
		refresh = 4
	case domain.TaskBlocked:
		refresh = 8
	}
	llmActs, llmWaiting, llmWaitSecs, llmLast := buildLLMActivity(audit, t.State)
	// Backfill the live console with the last commands so a refresh keeps history.
	consoleTail := commands
	const consoleShown = 15
	if len(consoleTail) > consoleShown {
		consoleTail = consoleTail[len(consoleTail)-consoleShown:]
	}
	s.render(w, r, "task", view{Title: "Task", Refresh: refresh, Data: taskData{
		Task: t, Company: company, Intents: intents, Commands: commands,
		Findings: tf, FindingsSAST: tfSAST, FindingsDAST: tfDAST, Approvals: approvals, Audit: audit,
		Evidence: ev, EvTotal: evTotal, EvOK: evOK, EvProblem: evProblem, Retests: retests,
		Coverage: coverage, Questions: questions, OOB: oobs, Directives: directives,
		Conclusions: conclusions, Transitions: transitions, HasPendingApprovals: hasPending,
		LLMActivity: llmActs, LLMWaiting: llmWaiting, LLMWaitSecs: llmWaitSecs, LLMLast: llmLast,
		ConsoleTail: consoleTail, DeadEnds: deadEnds, Loot: loot, Chain: chain, FootholdDur: footholdDur(t),
		NextPhase: string(nextPhase), NextPhaseLabel: nextPhaseLabel,
	}})
}

// phaseNode is one methodology phase prepared for the graph view.
type phaseNode struct {
	Key         string
	Label       string
	Current     bool
	Done        bool
	Conclusions []domain.Conclusion
	X           int // SVG x of the node's left edge
}

// intentNode is an intent flattened with its depth for tree rendering.
type intentNode struct {
	Intent domain.Intent
	Depth  int
}

// treeNodeView is one intent placed in the decision-graph SVG.
type treeNodeView struct {
	X, Y      int
	Label     string
	Rationale string
	State     string
}

// treeEdgeView is an elbow connector from a parent node to a child node.
type treeEdgeView struct {
	X1, Y1, MidX, X2, Y2 int
}

type graphData struct {
	Task        domain.Task
	Company     domain.Company
	Phases      []phaseNode
	Transitions []domain.PhaseTransition
	Tree        []intentNode
	TreeNodes   []treeNodeView
	TreeEdges   []treeEdgeView
	TreeW       int
	TreeH       int
	Conclusions []domain.Conclusion
	SVGWidth    int
}

// node box geometry for the decision graph.
const treeNodeW, treeNodeH, treeColW, treeRowH = 210, 38, 250, 52

// clipStr truncates s to n runes with an ellipsis, for SVG labels.
func clipStr(s string, n int) string {
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// layoutIntentTree places intents as a left-to-right tree: depth → column, DFS
// visitation order → row. Returns the node boxes, the elbow edges parent→child,
// and the overall SVG size.
func layoutIntentTree(intents []domain.Intent) ([]treeNodeView, []treeEdgeView, int, int) {
	children := map[string][]domain.Intent{}
	known := map[string]bool{}
	for _, it := range intents {
		known[it.ID] = true
	}
	for _, it := range intents {
		parent := it.ParentID
		if parent != "" && !known[parent] {
			parent = ""
		}
		children[parent] = append(children[parent], it)
	}
	var nodes []treeNodeView
	var edges []treeEdgeView
	type xy struct{ x, y int }
	pos := map[string]xy{}
	row, maxDepth := 0, 0
	var walk func(parent string, depth int)
	walk = func(parent string, depth int) {
		for _, it := range children[parent] {
			x, y := depth*treeColW, row*treeRowH
			row++
			if depth > maxDepth {
				maxDepth = depth
			}
			pos[it.ID] = xy{x, y}
			nodes = append(nodes, treeNodeView{X: x, Y: y,
				Label: clipStr(it.Summary, 30), Rationale: clipStr(it.Rationale, 44), State: string(it.State)})
			if p, ok := pos[parent]; ok {
				edges = append(edges, treeEdgeView{
					X1: p.x + treeNodeW, Y1: p.y + treeNodeH/2,
					MidX: x - 14, X2: x, Y2: y + treeNodeH/2,
				})
			}
			if depth < 14 {
				walk(it.ID, depth+1)
			}
		}
	}
	walk("", 0)
	w := (maxDepth+1)*treeColW - (treeColW - treeNodeW) + 20
	h := row*treeRowH + 10
	if row == 0 {
		w, h = 0, 0
	}
	return nodes, edges, w, h
}

// getTaskGraph renders the plan/methodology/decision graph for a task: the phase
// pipeline (current highlighted), the between-phase reasoning, the decision tree
// of intents, and the recorded conclusions ("truths") grouped by phase.
func (s *Server) getTaskGraph(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	t, err := s.Store.GetTask(ctx, id)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "Task not found.")
		return
	}
	company, _ := s.Store.GetCompany(ctx, t.CompanyID)
	intents, _ := s.Store.ListIntents(ctx, id)
	transitions, _ := s.Store.ListPhaseTransitions(ctx, id)
	conclusions, _ := s.Store.ListConclusions(ctx, id)

	cur := t.Phase
	if cur == "" {
		cur = domain.PhaseRecon
	}
	// Index of the current phase, to mark earlier ones done.
	curIdx := 0
	for i, p := range domain.MethodologyPhases {
		if p == cur {
			curIdx = i
		}
	}
	byPhase := map[domain.Phase][]domain.Conclusion{}
	for _, c := range conclusions {
		byPhase[c.Phase] = append(byPhase[c.Phase], c)
	}
	const nodeW, gap = 150, 40
	var phases []phaseNode
	for i, p := range domain.MethodologyPhases {
		phases = append(phases, phaseNode{
			Key: string(p), Label: domain.PhaseLabel(p),
			Current: i == curIdx, Done: i < curIdx,
			Conclusions: byPhase[p], X: i * (nodeW + gap),
		})
	}
	tnodes, tedges, tw, th := layoutIntentTree(intents)
	s.render(w, r, "taskgraph", view{Title: "Plan graph", Data: graphData{
		Task: t, Company: company, Phases: phases, Transitions: transitions,
		Tree: buildIntentTree(intents), TreeNodes: tnodes, TreeEdges: tedges, TreeW: tw, TreeH: th,
		Conclusions: conclusions,
		SVGWidth:    len(domain.MethodologyPhases)*(nodeW+gap) + 10,
	}})
}

// buildIntentTree flattens intents into a depth-ordered list following ParentID,
// so the template can render the decision tree with indentation.
func buildIntentTree(intents []domain.Intent) []intentNode {
	children := map[string][]domain.Intent{}
	known := map[string]bool{}
	for _, it := range intents {
		known[it.ID] = true
	}
	for _, it := range intents {
		parent := it.ParentID
		if parent != "" && !known[parent] {
			parent = "" // orphan → treat as root
		}
		children[parent] = append(children[parent], it)
	}
	var out []intentNode
	var walk func(parent string, depth int)
	walk = func(parent string, depth int) {
		for _, it := range children[parent] {
			out = append(out, intentNode{Intent: it, Depth: depth})
			if depth < 12 {
				walk(it.ID, depth+1)
			}
		}
	}
	walk("", 0)
	return out
}

// getFlow serves the exact captured bytes of one evidence record as plain text
// so an operator can read the raw request/response flow behind a finding.
func (s *Server) getFlow(w http.ResponseWriter, r *http.Request) {
	led := s.Engine.Evidence
	if led == nil {
		s.renderError(w, r, http.StatusServiceUnavailable, "Evidence ledger not configured.")
		return
	}
	e, err := s.Store.GetEvidence(r.Context(), r.PathValue("id"))
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "Evidence not found.")
		return
	}
	content, err := led.ReadContent(e)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Evidence content unreadable (tampered or missing).")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", "inline; filename=\"flow-"+e.ID+".txt\"")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
}

// postRetest kicks off a finding re-verification. It runs asynchronously (the
// retest re-executes tools and can take a while); the operator refreshes the
// task page to see the verdict and fresh receipts.
// cmdView is a bound command (the exploitation payload + its output) shown on a
// finding's detail page.
type cmdView struct {
	Argv      string
	ExitCode  int
	Duration  string
	Stdout    string
	Stderr    string
	Truncated bool
	StartedAt time.Time
}

// evFlowView is a bound captured HTTP flow (proof) shown on a finding's detail.
type evFlowView struct {
	Seq    int
	Method string
	URL    string
	Status string
	Host   string
	Hash   string
	Kind   string
}

type findingDetail struct {
	Finding  domain.Finding
	Company  domain.Company
	Task     domain.Task
	Commands []cmdView      // the exact commands/payloads that prove it
	Flows    []evFlowView   // captured request/response flows
	Assets   []domain.Asset // affected assets
	Retests  []domain.Retest
}

// getFinding renders a single finding with its stored exploitation payload (the
// bound commands), captured HTTP evidence flows, affected assets and retest
// history — plus the re-verify action.
func (s *Server) getFinding(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	f, err := s.Store.GetFinding(ctx, id)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "Finding not found.")
		return
	}
	company, _ := s.Store.GetCompany(ctx, f.CompanyID)
	task, _ := s.Store.GetTask(ctx, f.TaskID)

	wantCmd := map[string]bool{}
	for _, cid := range f.CommandIDs {
		wantCmd[cid] = true
	}
	var cmds []cmdView
	if len(wantCmd) > 0 {
		all, _ := s.Store.ListCommands(ctx, f.TaskID)
		for _, c := range all {
			if !wantCmd[c.ID] {
				continue
			}
			cmds = append(cmds, cmdView{
				Argv: strings.Join(c.Argv, " "), ExitCode: c.ExitCode,
				Duration: c.Duration.Round(time.Millisecond).String(),
				Stdout:   clipStr(c.Stdout, 4000), Stderr: clipStr(c.Stderr, 2000),
				Truncated: c.Truncated, StartedAt: c.StartedAt,
			})
		}
	}

	wantEv := map[string]bool{}
	for _, eid := range f.EvidenceIDs {
		wantEv[eid] = true
	}
	var flows []evFlowView
	if len(wantEv) > 0 {
		all, _ := s.Store.ListEvidence(ctx, f.TaskID)
		for _, e := range all {
			if !wantEv[e.ID] {
				continue
			}
			flows = append(flows, evFlowView{
				Seq: e.Seq, Method: e.Meta["method"], URL: e.Meta["url"],
				Status: e.Meta["status"], Host: e.Meta["host"],
				Hash: e.ContentSHA256, Kind: string(e.Kind),
			})
		}
	}

	wantAsset := map[string]bool{}
	for _, aid := range f.AssetIDs {
		wantAsset[aid] = true
	}
	var assets []domain.Asset
	if len(wantAsset) > 0 {
		all, _ := s.Store.ListAssets(ctx, f.CompanyID)
		for _, a := range all {
			if wantAsset[a.ID] {
				assets = append(assets, a)
			}
		}
	}

	retests, _ := s.Store.ListRetests(ctx, f.ID)
	s.render(w, r, "finding", view{Title: "Finding", Data: findingDetail{
		Finding: f, Company: company, Task: task,
		Commands: cmds, Flows: flows, Assets: assets, Retests: retests,
	}})
}

func (s *Server) postRetest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	f, err := s.Store.GetFinding(r.Context(), id)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "Finding not found.")
		return
	}
	by := "web"
	if u := userFrom(r); u != nil {
		by = u.Username
	}
	go func() {
		rctx, cancel := context.WithTimeout(context.Background(), 1*time.Hour)
		defer cancel()
		if _, err := s.Engine.Retest(rctx, id, by); err != nil {
			slog.Warn("web: retest ended with error", "finding", id, "err", err.Error())
		}
	}()
	// Back to wherever the retest was triggered from (finding detail or task).
	if ref := r.Referer(); strings.Contains(ref, "/findings/") {
		redirect(w, r, "/findings/"+id)
		return
	}
	redirect(w, r, "/tasks/"+f.TaskID)
}

// postAnswer records an operator answer to a side-question and resumes the task
// asynchronously.
func (s *Server) postAnswer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	q, err := s.Store.GetQuestion(r.Context(), id)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "Question not found.")
		return
	}
	answer := strings.TrimSpace(r.PostFormValue("answer"))
	by := "web"
	if u := userFrom(r); u != nil {
		by = u.Username
	}
	task, _ := s.Store.GetTask(r.Context(), q.TaskID)
	go func(skills []string) {
		rctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()
		if err := s.Engine.AnswerQuestion(rctx, id, answer, by, skills); err != nil {
			slog.Warn("web: answer-question resume error", "question", id, "err", err.Error())
		}
	}(task.Skills)
	redirect(w, r, "/tasks/"+q.TaskID)
}

func (s *Server) postDecide(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	approved := r.PostFormValue("decision") == "approve"
	ap, err := s.Store.GetApproval(ctx, id)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "Approval not found.")
		return
	}
	if _, ok := s.authTask(ctx, userFrom(r), ap.TaskID); !ok {
		s.renderError(w, r, http.StatusNotFound, "Approval not found.")
		return
	}
	by := "web"
	if u := userFrom(r); u != nil {
		by = u.Username
	}
	// Resume the engine asynchronously; Decide records the decision and, when
	// approved, continues the run.
	task, _ := s.Store.GetTask(ctx, ap.TaskID)
	go func(skills []string) {
		rctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()
		if err := s.Engine.Decide(rctx, id, approved, by, skills); err != nil {
			slog.Warn("web: approval resume ended with error", "approval", id, "err", err.Error())
		}
	}(task.Skills)
	redirect(w, r, "/tasks/"+ap.TaskID)
}

// postApproveAllTask approves every pending approval of one task at once.
func (s *Server) postApproveAllTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	by := approverName(r)
	task, _ := s.Store.GetTask(r.Context(), id)
	go func(skills []string) {
		rctx, cancel := context.WithTimeout(context.Background(), 4*time.Hour)
		defer cancel()
		if n, err := s.Engine.ApproveAllForTask(rctx, id, by, skills); err != nil {
			slog.Warn("web: approve-all (task) ended with error", "task", id, "approved", n, "err", err.Error())
		}
	}(task.Skills)
	redirect(w, r, "/tasks/"+id)
}

// postRetryTask re-runs a task that ended (failed/canceled/done).
func (s *Server) postRetryTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, _ := s.Store.GetTask(r.Context(), id)
	go func(skills []string) {
		rctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()
		if err := s.Engine.RetryTask(rctx, id, skills); err != nil {
			slog.Warn("web: retry ended with error", "task", id, "err", err.Error())
		}
	}(t.Skills)
	redirect(w, r, "/tasks/"+id)
}

// postAdvanceTaskPhase forces a task to the next methodology phase (or a given
// one). The running loop picks the new phase up at its next turn. Operator control
// for a run that is stuck analyzing and not moving to exploitation.
func (s *Server) postAdvanceTaskPhase(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, err := s.Store.GetTask(r.Context(), id)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "Task not found.")
		return
	}
	from := t.Phase
	if from == "" {
		from = domain.PhaseRecon
	}
	to := domain.Phase(strings.ToLower(strings.TrimSpace(r.FormValue("to"))))
	if to == "" {
		to = domain.NextPhase(from) // default: the next phase
	}
	if to == "" || !domain.ValidPhase(to) {
		s.renderError(w, r, http.StatusBadRequest, "No next phase to advance to.")
		return
	}
	_, _ = s.Store.AddPhaseTransition(r.Context(), domain.PhaseTransition{
		TaskID: id, From: from, To: to,
		Rationale: "operator forced advance from the dashboard",
		Plan:      "Operator decided this phase was done; act on what is known in " + domain.PhaseLabel(to) + ".",
	})
	if err := s.Store.SetTaskPhase(r.Context(), id, to); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not advance phase: "+err.Error())
		return
	}
	_ = s.Store.Audit(r.Context(), domain.AuditEvent{CompanyID: t.CompanyID, TaskID: id,
		Kind: "phase.operator_advance", Message: string(from) + " → " + string(to)})
	redirect(w, r, "/tasks/"+id)
}

// postPauseTask pauses one task; the running loop stops at its next turn.
func (s *Server) postPauseTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.Engine.PauseTask(r.Context(), id); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not pause: "+err.Error())
		return
	}
	redirect(w, r, "/tasks/"+id)
}

// postResumeTask continues a paused task from where it left off.
func (s *Server) postResumeTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, _ := s.Store.GetTask(r.Context(), id)
	go func(skills []string) {
		rctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
		defer cancel()
		if err := s.Engine.ResumeTask(rctx, id, skills); err != nil {
			slog.Warn("web: resume ended with error", "task", id, "err", err.Error())
		}
	}(t.Skills)
	redirect(w, r, "/tasks/"+id)
}

// postPauseCompany pauses every active task of an engagement.
func (s *Server) postPauseCompany(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.Engine.PauseCompany(r.Context(), id); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not pause engagement: "+err.Error())
		return
	}
	redirect(w, r, "/companies/"+id)
}

// postResumeCompany resumes every paused task of an engagement, each in its own
// background run.
func (s *Server) postResumeCompany(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.Engine.ResumeCompany(r.Context(), id, s.startTask); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not resume engagement: "+err.Error())
		return
	}
	redirect(w, r, "/companies/"+id)
}

// postAgent creates or updates an agent profile.
func (s *Server) postAgent(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" {
		s.renderError(w, r, http.StatusBadRequest, "Agent name is required.")
		return
	}
	var skills []string
	for _, s := range strings.Split(r.PostFormValue("skills"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			skills = append(skills, s)
		}
	}
	_, err := s.Store.UpsertAgent(r.Context(), domain.AgentProfile{
		Name:         name,
		Role:         strings.TrimSpace(r.PostFormValue("role")),
		Instructions: strings.TrimSpace(r.PostFormValue("instructions")),
		Skills:       skills,
		Enabled:      true,
	})
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not save agent: "+err.Error())
		return
	}
	redirect(w, r, "/")
}

// postDeleteAgent removes an agent profile.
func (s *Server) postDeleteAgent(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.DeleteAgent(r.Context(), r.PathValue("name")); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, err.Error())
		return
	}
	redirect(w, r, "/")
}

// postDirective posts an operator steering message ("chat") to a task. It is
// injected into the agent's context on its next turn to redirect the run.
func (s *Server) postDirective(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	text := strings.TrimSpace(r.PostFormValue("text"))
	if text == "" {
		redirect(w, r, "/tasks/"+id)
		return
	}
	if len(text) > 4000 {
		text = text[:4000]
	}
	_, err := s.Store.AddDirective(r.Context(), domain.Directive{TaskID: id, Text: text, By: approverName(r)})
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not post message: "+err.Error())
		return
	}
	redirect(w, r, "/tasks/"+id)
}

// postAutoApprove toggles a task's auto-approve mode. Turning it ON also clears
// any currently-pending approvals (so one click approves the queue AND
// pre-authorizes the rest of the run); turning it OFF just stops auto-approving.
func (s *Server) postAutoApprove(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	on := r.PostFormValue("on") == "1"
	if err := s.Store.SetTaskAutoApprove(r.Context(), id, on); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not change auto-approve: "+err.Error())
		return
	}
	if on {
		by := approverName(r)
		task, _ := s.Store.GetTask(r.Context(), id)
		go func(skills []string) {
			rctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
			defer cancel()
			if n, err := s.Engine.ApproveAllForTask(rctx, id, by, skills); err != nil {
				slog.Warn("web: auto-approve clear-queue ended with error", "task", id, "approved", n, "err", err.Error())
			}
		}(task.Skills)
	}
	redirect(w, r, "/tasks/"+id)
}

// postApproveAllPending approves every pending approval across all tasks.
func (s *Server) postApproveAllPending(w http.ResponseWriter, r *http.Request) {
	by := approverName(r)
	go func() {
		rctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
		defer cancel()
		if n, err := s.Engine.ApproveAllPending(rctx, by); err != nil {
			slog.Warn("web: approve-all (global) ended with error", "approved", n, "err", err.Error())
		}
	}()
	redirect(w, r, "/")
}

// approverName is the username recorded as the approver.
func approverName(r *http.Request) string {
	if u := userFrom(r); u != nil {
		return u.Username
	}
	return "web"
}

// ---- settings & MFA ----

type settingsData struct {
	PendingSecret string
	OTPAuthURI    string

	// LLM configuration (web-editable).
	LLMProvider string
	LLMBaseURL  string
	LLMModel    string
	LLMKeySet   bool
	LLMSource   string // "web", "web-pool", or "env"
	LLMMaxTok   int

	// LLMPool is the list of named profiles the operator configured (keys
	// redacted). When it has entries it is the active LLM config.
	LLMPool      []llmProfileView
	Orchestrator string // "single" or "planner-worker"

	// Edit, when set (from ?edit=<name>), pre-fills the add/update form with that
	// profile's values so the operator can edit it in place. The key is never
	// pre-filled; leaving it blank keeps the stored one.
	Edit *llmProfileView

	// APIKeys are the current user's personal HTTP-API keys (hashes redacted).
	APIKeys []apiKeyView
	// NewAPIKey holds a freshly minted key, shown exactly once after creation.
	NewAPIKey string
}

type apiKeyView struct {
	ID       string
	Name     string
	Prefix   string
	Created  time.Time
	LastUsed *time.Time
	Revoked  bool
}

// llmProfileView is one pool entry for display; the API key is reduced to a
// present/absent flag so a secret is never rendered.
type llmProfileView struct {
	Name      string
	Provider  string
	BaseURL   string
	Model     string
	Roles     string // comma-joined for display
	Priority  int
	MaxTokens int
	KeySet    bool
	Disabled  bool
}

// llmSettingsData reads the currently effective LLM config for display.
func (s *Server) llmSettingsData(r *http.Request) settingsData {
	prov, base, model, keySet, source := s.Engine.EffectiveLLM(r.Context())
	d := settingsData{
		LLMProvider: prov, LLMBaseURL: base, LLMModel: model,
		LLMKeySet: keySet, LLMSource: source,
	}
	if ov, ok, _ := s.Store.GetLLMSettings(r.Context()); ok {
		d.LLMMaxTok = ov.MaxTokens
	}
	// The named-profile pool (keys redacted to a present/absent flag).
	editName := strings.TrimSpace(r.URL.Query().Get("edit"))
	if profs, err := s.Store.GetLLMProfiles(r.Context()); err == nil {
		for _, p := range profs {
			v := llmProfileView{
				Name: p.Name, Provider: p.Provider, BaseURL: p.BaseURL, Model: p.Model,
				Roles: strings.Join(p.Roles, ", "), Priority: p.Priority, MaxTokens: p.MaxTokens,
				KeySet: p.APIKey != "", Disabled: p.Disabled,
			}
			d.LLMPool = append(d.LLMPool, v)
			if editName != "" && strings.EqualFold(p.Name, editName) {
				vv := v
				d.Edit = &vv
			}
		}
	}
	d.Orchestrator = "single"
	if m, ok, _ := s.Store.GetOrchestrator(r.Context()); ok && m != "" {
		d.Orchestrator = m
	} else if s.Cfg.Orchestrator != "" {
		d.Orchestrator = s.Cfg.Orchestrator
	}
	// The signed-in user's personal API keys (hashes never shown).
	if u := userFrom(r); u != nil {
		if ks, err := s.Store.ListAPIKeysByUser(r.Context(), u.ID); err == nil {
			for _, k := range ks {
				d.APIKeys = append(d.APIKeys, apiKeyView{
					ID: k.ID, Name: k.Name, Prefix: k.Prefix,
					Created: k.CreatedAt, LastUsed: k.LastUsedAt, Revoked: k.Revoked,
				})
			}
		}
	}
	return d
}

func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, "settings", view{Title: "Settings", Data: s.llmSettingsData(r)})
}

func (s *Server) postSettingsPassword(w http.ResponseWriter, r *http.Request) {
	user := userFrom(r)
	cur := r.PostFormValue("current_password")
	if !webauth.VerifyPassword(user.PasswordHash, cur) {
		s.render(w, r, "settings", view{Title: "Settings", Err: "Current password is incorrect."})
		return
	}
	np := r.PostFormValue("new_password")
	if np != r.PostFormValue("confirm_password") {
		s.render(w, r, "settings", view{Title: "Settings", Err: "New passwords do not match."})
		return
	}
	if msg := webauth.PasswordPolicy(np, user.Username); msg != "" {
		s.render(w, r, "settings", view{Title: "Settings", Err: msg})
		return
	}
	hash, err := webauth.HashPassword(np)
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not hash password.")
		return
	}
	_ = s.Store.SetPassword(r.Context(), user.ID, hash)
	s.render(w, r, "settings", view{Title: "Settings", OK: "Password updated."})
}

// postSettingsLLM saves the web-configured LLM profile. A blank API-key field
// keeps the previously stored key, so the operator can change the model without
// re-entering the secret. The key value is never rendered back.
func (s *Server) postSettingsLLM(w http.ResponseWriter, r *http.Request) {
	provider := strings.ToLower(strings.TrimSpace(r.PostFormValue("provider")))
	model := strings.TrimSpace(r.PostFormValue("model"))
	baseURL := strings.TrimSpace(r.PostFormValue("base_url"))
	key := strings.TrimSpace(r.PostFormValue("api_key"))
	maxTok, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("max_tokens")))

	switch provider {
	case "anthropic", "openai", "ollama":
	default:
		s.render(w, r, "settings", view{Title: "Settings", Err: "Choose a valid provider.", Data: s.llmSettingsData(r)})
		return
	}
	if model == "" {
		s.render(w, r, "settings", view{Title: "Settings", Err: "Model is required.", Data: s.llmSettingsData(r)})
		return
	}

	cfg := domain.LLMSettings{Provider: provider, BaseURL: baseURL, Model: model, MaxTokens: maxTok}
	// Preserve the existing key when the field is left blank.
	if key == "" {
		if prev, ok, _ := s.Store.GetLLMSettings(r.Context()); ok {
			cfg.APIKey = prev.APIKey
		}
	} else {
		cfg.APIKey = key
	}
	if err := s.Store.SetLLMSettings(r.Context(), cfg); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not save LLM settings.")
		return
	}
	s.render(w, r, "settings", view{Title: "Settings", OK: "LLM configuration saved. It applies to the next task run.", Data: s.llmSettingsData(r)})
}

// postSettingsLLMClear removes the web override so the engine falls back to the
// startup environment configuration.
func (s *Server) postSettingsLLMClear(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.ClearLLMSettings(r.Context()); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not clear LLM settings.")
		return
	}
	s.render(w, r, "settings", view{Title: "Settings", OK: "LLM override cleared; using environment configuration.", Data: s.llmSettingsData(r)})
}

// postSettingsLLMTest runs a minimal completion against the effective LLM config
// and reports whether it answered.
func (s *Server) postSettingsLLMTest(w http.ResponseWriter, r *http.Request) {
	res, err := s.Engine.TestLLM(r.Context())
	d := s.llmSettingsData(r)
	if err != nil {
		s.render(w, r, "settings", view{Title: "Settings", Err: "LLM test failed: " + err.Error(), Data: d})
		return
	}
	head := res.Provider + " / " + res.Model
	if res.ToolCalling {
		s.render(w, r, "settings", view{Title: "Settings", OK: "✓ " + head + " — " + res.Note, Data: d})
		return
	}
	// Connected but tool-calling missing is a real problem for the agent, so
	// surface it as a warning, not a success.
	s.render(w, r, "settings", view{Title: "Settings", Err: "⚠ " + head + " — " + res.Note, Data: d})
}

var validLLMRoles = map[string]bool{"planner": true, "worker": true, "judge": true, "any": true}

// postSettingsLLMProfile adds or updates one named profile in the LLM pool. A
// profile with an existing name is replaced (a blank key keeps the stored one);
// this is how the operator configures two or more models with distinct roles.
func (s *Server) postSettingsLLMProfile(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	provider := strings.ToLower(strings.TrimSpace(r.PostFormValue("provider")))
	model := strings.TrimSpace(r.PostFormValue("model"))
	baseURL := strings.TrimSpace(r.PostFormValue("base_url"))
	key := strings.TrimSpace(r.PostFormValue("api_key"))
	noAuth := r.PostFormValue("no_auth") == "1"
	maxTok, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("max_tokens")))
	priority, _ := strconv.Atoi(strings.TrimSpace(r.PostFormValue("priority")))

	fail := func(msg string) {
		s.render(w, r, "settings", view{Title: "Settings", Err: msg, Data: s.llmSettingsData(r)})
	}
	if name == "" {
		fail("Profile name is required.")
		return
	}
	switch provider {
	case "anthropic", "openai", "ollama":
	default:
		fail("Choose a valid provider.")
		return
	}
	if noAuth && provider == "anthropic" {
		fail("anthropic always requires an API key; uncheck \"no API key\" or use an openai-compatible/ollama provider for unauthenticated endpoints.")
		return
	}
	if model == "" {
		fail("Model is required.")
		return
	}
	var roles []string
	for _, role := range r.PostForm["roles"] {
		role = strings.ToLower(strings.TrimSpace(role))
		if validLLMRoles[role] {
			roles = append(roles, role)
		}
	}
	if len(roles) == 0 {
		roles = []string{"any"}
	}

	profs, _ := s.Store.GetLLMProfiles(r.Context())
	np := domain.LLMProfile{
		Name: name, Provider: provider, BaseURL: baseURL, Model: model,
		APIKey: key, MaxTokens: maxTok, Roles: roles, Priority: priority,
	}
	if noAuth {
		np.APIKey = "" // explicit unauthenticated endpoint (no Authorization header)
	}
	replaced := false
	for i := range profs {
		if strings.EqualFold(profs[i].Name, name) {
			// Keep the stored secret only when the field is blank AND the operator
			// did not ask for an unauthenticated endpoint.
			if key == "" && !noAuth {
				np.APIKey = profs[i].APIKey
			}
			profs[i] = np
			replaced = true
			break
		}
	}
	if !replaced {
		profs = append(profs, np)
	}
	if err := s.Store.SetLLMProfiles(r.Context(), profs); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not save the LLM profile.")
		return
	}
	s.render(w, r, "settings", view{Title: "Settings",
		OK:   "Saved profile " + name + ". The pool now has " + strconv.Itoa(len(profs)) + " profile(s); it applies to the next task run.",
		Data: s.llmSettingsData(r)})
}

// postSettingsLLMProfileDelete removes one profile from the pool by name.
func (s *Server) postSettingsLLMProfileDelete(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	profs, _ := s.Store.GetLLMProfiles(r.Context())
	out := profs[:0]
	for _, p := range profs {
		if !strings.EqualFold(p.Name, name) {
			out = append(out, p)
		}
	}
	if err := s.Store.SetLLMProfiles(r.Context(), out); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not delete the LLM profile.")
		return
	}
	s.render(w, r, "settings", view{Title: "Settings", OK: "Removed profile " + name + ".", Data: s.llmSettingsData(r)})
}

// postSettingsLLMProfileToggle enables/disables a pool profile without deleting
// it (a disabled profile stays saved but is left out of the active pool).
func (s *Server) postSettingsLLMProfileToggle(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	profs, _ := s.Store.GetLLMProfiles(r.Context())
	state := "enabled"
	for i := range profs {
		if strings.EqualFold(profs[i].Name, name) {
			profs[i].Disabled = !profs[i].Disabled
			if profs[i].Disabled {
				state = "disabled"
			}
		}
	}
	if err := s.Store.SetLLMProfiles(r.Context(), profs); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not toggle the LLM profile.")
		return
	}
	s.render(w, r, "settings", view{Title: "Settings", OK: "Profile " + name + " " + state + ".", Data: s.llmSettingsData(r)})
}

// postSettingsOrchestrator sets how the engine drives a task: one agent that does
// everything ("single"), or a planner that dispatches workers ("planner-worker"),
// which is what makes a planner-role and a worker-role model work together.
func (s *Server) postSettingsOrchestrator(w http.ResponseWriter, r *http.Request) {
	mode := strings.ToLower(strings.TrimSpace(r.PostFormValue("orchestrator")))
	if mode != "single" && mode != "planner-worker" {
		s.render(w, r, "settings", view{Title: "Settings", Err: "Choose single or planner-worker.", Data: s.llmSettingsData(r)})
		return
	}
	if err := s.Store.SetOrchestrator(r.Context(), mode); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not save the orchestrator mode.")
		return
	}
	s.render(w, r, "settings", view{Title: "Settings", OK: "Orchestrator set to " + mode + ".", Data: s.llmSettingsData(r)})
}

func (s *Server) postMFAEnroll(w http.ResponseWriter, r *http.Request) {
	user := userFrom(r)
	secret := webauth.NewTOTPSecret()
	// Store disabled until the operator proves a working code.
	if err := s.Store.SetMFA(r.Context(), user.ID, secret, false); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not start MFA enrollment.")
		return
	}
	s.render(w, r, "settings", view{Title: "Settings", Data: settingsData{
		PendingSecret: secret,
		OTPAuthURI:    webauth.TOTPURI("HUITZ", user.Username, secret),
	}})
}

func (s *Server) postMFAActivate(w http.ResponseWriter, r *http.Request) {
	user := userFrom(r)
	// Re-read to get the freshly enrolled secret.
	fresh, err := s.Store.GetUser(r.Context(), user.ID)
	if err != nil || fresh.MFASecret == "" {
		s.renderError(w, r, http.StatusBadRequest, "Start MFA enrollment first.")
		return
	}
	code := strings.TrimSpace(r.PostFormValue("code"))
	if !webauth.VerifyTOTP(fresh.MFASecret, code) {
		s.render(w, r, "settings", view{Title: "Settings", Err: "Code did not verify. Try again.",
			Data: settingsData{PendingSecret: fresh.MFASecret, OTPAuthURI: webauth.TOTPURI("HUITZ", user.Username, fresh.MFASecret)}})
		return
	}
	_ = s.Store.SetMFA(r.Context(), user.ID, fresh.MFASecret, true)
	s.render(w, r, "settings", view{Title: "Settings", OK: "Two-factor authentication enabled."})
}

func (s *Server) postMFADisable(w http.ResponseWriter, r *http.Request) {
	user := userFrom(r)
	// Require the account password to turn MFA off.
	if !webauth.VerifyPassword(user.PasswordHash, r.PostFormValue("current_password")) {
		s.render(w, r, "settings", view{Title: "Settings", Err: "Password is incorrect; MFA not changed."})
		return
	}
	_ = s.Store.SetMFA(r.Context(), user.ID, "", false)
	s.render(w, r, "settings", view{Title: "Settings", OK: "Two-factor authentication disabled."})
}

// sortedSkills returns skills grouped offensive-last for display.
func sortedSkills(all []skills.Skill) []skills.Skill {
	out := append([]skills.Skill(nil), all...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Offensive != out[j].Offensive {
			return !out[i].Offensive
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// getReport renders (or downloads) the engagement report for a company. It is
// session-protected like the rest of the UI; the self-contained HTML opens in
// the browser, and ?format=md&download=1 downloads the Markdown deliverable.
func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	companyID := r.PathValue("id")
	b := report.New(s.Store, s.Engine.Evidence)
	m, err := b.Build(r.Context(), companyID, s.Version)
	if err != nil {
		s.renderError(w, r, http.StatusNotFound, "Engagement not found.")
		return
	}
	slug := reportSlug(m.Company.Name)
	if strings.ToLower(r.URL.Query().Get("format")) == "md" {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		if r.URL.Query().Get("download") != "" {
			w.Header().Set("Content-Disposition", "attachment; filename=\"huitz-report-"+slug+".md\"")
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(m.Markdown()))
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.URL.Query().Get("download") != "" {
		w.Header().Set("Content-Disposition", "attachment; filename=\"huitz-report-"+slug+".html\"")
	}
	// The report document is self-contained: inline styles, no scripts/assets.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(m.HTML()))
}

// reportSlug reduces a company name to a filename-safe slug.
func reportSlug(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ' || r == '-' || r == '_':
			b.WriteByte('-')
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		return "engagement"
	}
	if len(slug) > 48 {
		slug = slug[:48]
	}
	return slug
}

// getTaskStream relays a task's live activity to the browser as Server-Sent
// Events: command start, output chunks, command end, and audit events. The page
// opens this with EventSource and appends to a live console in real time.
func (s *Server) getTaskStream(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	hub := s.Engine.Stream
	if hub == nil {
		http.Error(w, "streaming not available", http.StatusServiceUnavailable)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	subID, ch := hub.Subscribe(id)
	defer hub.Unsubscribe(id, subID)

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // disable proxy buffering
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		case e, open := <-ch:
			if !open {
				return
			}
			b, err := json.Marshal(e)
			if err != nil {
				continue
			}
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", e.Type, b)
			flusher.Flush()
		}
	}
}

// getDashboardStream emits a Server-Sent "changed" event whenever engagement
// activity happens (polls a cheap ActivitySignal), so the dashboard refreshes
// promptly without a blind timer. No per-task hub needed — it reflects global
// activity the viewer is allowed to see.
func (s *Server) getDashboardStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	ctx := r.Context()
	last, _ := s.Store.ActivitySignal(ctx)
	tick := time.NewTicker(4 * time.Second)
	defer tick.Stop()
	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-keepalive.C:
			fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		case <-tick.C:
			sig, err := s.Store.ActivitySignal(ctx)
			if err != nil || sig == last {
				continue
			}
			last = sig
			fmt.Fprint(w, "event: changed\ndata: {}\n\n")
			flusher.Flush()
		}
	}
}

// ---- admin: user management ----

type userRow struct {
	ID       string
	Username string
	Role     string
	MFA      bool
	IsSelf   bool
}

type usersData struct {
	Users []userRow
}

// getUsers lists accounts (admin only): create members, change roles, reset
// passwords, delete. Members only ever see their own engagements; the rest of the
// platform is shared, and admins see the general state.
func (s *Server) getUsers(w http.ResponseWriter, r *http.Request) {
	us, _ := s.Store.ListUsers(r.Context())
	me := userFrom(r)
	var rows []userRow
	for _, u := range us {
		role := u.Role
		if role == "" {
			role = "admin"
		}
		rows = append(rows, userRow{ID: u.ID, Username: u.Username, Role: role, MFA: u.MFAEnabled, IsSelf: me != nil && me.ID == u.ID})
	}
	s.render(w, r, "users", view{Title: "Users", Data: usersData{Users: rows}})
}

func (s *Server) postCreateUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	username := strings.TrimSpace(r.PostFormValue("username"))
	pass := r.PostFormValue("password")
	role := strings.TrimSpace(r.PostFormValue("role"))
	if role != "admin" {
		role = "member"
	}
	fail := func(msg string) { s.render(w, r, "users", view{Title: "Users", Err: msg, Data: s.usersData(ctx, r)}) }
	if username == "" || len(pass) < 10 {
		fail("Username is required and the password must be at least 10 characters.")
		return
	}
	if _, err := s.Store.GetUserByUsername(ctx, username); err == nil {
		fail("That username already exists.")
		return
	}
	hash, err := webauth.HashPassword(pass)
	if err != nil {
		fail("Could not hash the password.")
		return
	}
	if _, err := s.Store.CreateUser(ctx, domain.User{Username: username, PasswordHash: hash, Role: role, MustChange: true}); err != nil {
		fail("Could not create the user.")
		return
	}
	s.render(w, r, "users", view{Title: "Users", OK: "User created. They must change the password on first sign-in.", Data: s.usersData(ctx, r)})
}

func (s *Server) postUserRole(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	role := strings.TrimSpace(r.PostFormValue("role"))
	if role != "admin" {
		role = "member"
	}
	// Do not let an admin demote the last admin (lock-out guard).
	if role != "admin" {
		if us, _ := s.Store.ListUsers(ctx); countAdmins(us, id) == 0 {
			s.render(w, r, "users", view{Title: "Users", Err: "Cannot demote the last admin.", Data: s.usersData(ctx, r)})
			return
		}
	}
	_ = s.Store.SetUserRole(ctx, id, role)
	redirect(w, r, "/admin/users")
}

func (s *Server) postResetUserPassword(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	pass := r.PostFormValue("password")
	if len(pass) < 10 {
		s.render(w, r, "users", view{Title: "Users", Err: "New password must be at least 10 characters.", Data: s.usersData(ctx, r)})
		return
	}
	hash, err := webauth.HashPassword(pass)
	if err != nil {
		s.render(w, r, "users", view{Title: "Users", Err: "Could not hash the password.", Data: s.usersData(ctx, r)})
		return
	}
	_ = s.Store.SetPassword(ctx, id, hash)
	_ = s.Store.DeleteUserSessions(ctx, id) // force re-login
	redirect(w, r, "/admin/users")
}

func (s *Server) postDeleteUser(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	me := userFrom(r)
	if me != nil && me.ID == id {
		s.render(w, r, "users", view{Title: "Users", Err: "You cannot delete your own account.", Data: s.usersData(ctx, r)})
		return
	}
	if us, _ := s.Store.ListUsers(ctx); countAdmins(us, id) == 0 {
		s.render(w, r, "users", view{Title: "Users", Err: "Cannot delete the last admin.", Data: s.usersData(ctx, r)})
		return
	}
	_ = s.Store.DeleteUser(ctx, id)
	redirect(w, r, "/admin/users")
}

// countAdmins counts admins that would remain if the user `excludeID` were
// removed or demoted (empty role counts as admin).
func countAdmins(us []domain.User, excludeID string) int {
	n := 0
	for _, u := range us {
		if u.ID == excludeID {
			continue
		}
		if u.Role == "" || u.Role == "admin" {
			n++
		}
	}
	return n
}

func (s *Server) usersData(ctx context.Context, r *http.Request) usersData {
	us, _ := s.Store.ListUsers(ctx)
	me := userFrom(r)
	var rows []userRow
	for _, u := range us {
		role := u.Role
		if role == "" {
			role = "admin"
		}
		rows = append(rows, userRow{ID: u.ID, Username: u.Username, Role: role, MFA: u.MFAEnabled, IsSelf: me != nil && me.ID == u.ID})
	}
	return usersData{Users: rows}
}

// ---- per-user API keys ----

// postCreateAPIKey mints a personal API key for the signed-in user. The raw key
// is shown exactly once (only its SHA-256 is stored). A member's key carries that
// member's role and ownership scope on the HTTP API.
func (s *Server) postCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := userFrom(r)
	if u == nil {
		s.renderError(w, r, http.StatusForbidden, "Sign in first.")
		return
	}
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" {
		name = "api key"
	}
	raw, err := newAPIKeyString()
	if err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not generate a key.")
		return
	}
	prefix := raw
	if len(prefix) > 11 {
		prefix = raw[:11]
	}
	if _, err := s.Store.CreateAPIKey(ctx, domain.APIKey{
		UserID: u.ID, Name: name, Prefix: prefix, Hash: sha256HexWeb(raw),
	}); err != nil {
		s.renderError(w, r, http.StatusInternalServerError, "Could not save the key.")
		return
	}
	d := s.llmSettingsData(r)
	d.NewAPIKey = raw
	s.render(w, r, "settings", view{Title: "Settings",
		OK: "API key created — copy it now, it is shown only once.", Data: d})
}

// postRevokeAPIKey revokes one of the signed-in user's own keys.
func (s *Server) postRevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	u := userFrom(r)
	k, err := s.Store.GetAPIKey(ctx, r.PathValue("id"))
	if err != nil || u == nil || k.UserID != u.ID {
		s.renderError(w, r, http.StatusNotFound, "Key not found.")
		return
	}
	_ = s.Store.RevokeAPIKey(ctx, k.ID)
	redirect(w, r, "/settings")
}

// newAPIKeyString returns a key like "hz_" + 40 hex chars from crypto/rand.
func newAPIKeyString() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "hz_" + hex.EncodeToString(b), nil
}

func sha256HexWeb(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
