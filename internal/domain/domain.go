// Package domain holds HUITZ's core types: the objects shared across the
// engine, the stores, the guardrails and the API. It depends on nothing else
// in the project so every other package can import it freely.
package domain

import "time"

// ---------------------------------------------------------------------------
// Engagements, scope and targets
// ---------------------------------------------------------------------------

// Company is an engagement tenant. Every asset, task and finding belongs to
// exactly one company, which keeps one authorized engagement isolated from the
// next.
type Company struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// SourceDir is the engagement's authorized source-code tree. When set, tasks
	// in this engagement may run a SAST (code-review) pass over it; the task's
	// create form offers a toggle to enable that pass.
	SourceDir string `json:"source_dir,omitempty"`
	// OwnerID is the user id that created the engagement. Members see only their
	// own; admins see all. Empty = unowned (legacy / API-created), admin-only.
	OwnerID string `json:"owner_id,omitempty"`
	// Auth, when set, lets the agent test the surface BEHIND a login: operator-
	// provided credentials and/or a captured session cookie/header for the target.
	Auth      *AuthConfig `json:"auth,omitempty"`
	CreatedAt time.Time   `json:"created_at"`
}

// AuthConfig holds operator-provided authentication for an engagement so the
// agent can reach the authenticated surface. It is sensitive engagement data,
// stored locally and never exfiltrated.
type AuthConfig struct {
	// LoginURL is where the agent can authenticate (a login form/endpoint).
	LoginURL string `json:"login_url,omitempty"`
	// Username / Password are credentials the agent may use to log in.
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	// Cookie is a ready session cookie string (e.g. "SESSION=abc; other=1") the
	// agent can replay instead of logging in.
	Cookie string `json:"cookie,omitempty"`
	// Header is an extra auth header to send (e.g. "Authorization: Bearer <token>").
	Header string `json:"header,omitempty"`
	// LoggedInCheck is a string whose presence in a response proves the session is
	// authenticated (e.g. "Log out", a username), so the agent can confirm login.
	LoggedInCheck string `json:"logged_in_check,omitempty"`
}

// Configured reports whether any authentication material is present.
func (a *AuthConfig) Configured() bool {
	if a == nil {
		return false
	}
	return a.LoginURL != "" || a.Username != "" || a.Cookie != "" || a.Header != ""
}

// ScopeRule is a single authorization boundary for a company: a domain
// (optionally a wildcard) or a CIDR that the operator has confirmed is in
// scope. The engine may only act against addresses this permits.
type ScopeRule struct {
	ID        string `json:"id"`
	CompanyID string `json:"company_id"`
	// Kind is "domain" or "cidr".
	Kind string `json:"kind"`
	// Value is the domain (e.g. "example.com" or "*.example.com") or the CIDR
	// (e.g. "203.0.113.0/24").
	Value     string    `json:"value"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// ---------------------------------------------------------------------------
// Assets (the "what exists" graph)
// ---------------------------------------------------------------------------

// AssetKind enumerates the node types in the shared asset graph.
type AssetKind string

const (
	AssetDomain     AssetKind = "domain"
	AssetHost       AssetKind = "host" // an IP address
	AssetService    AssetKind = "service"
	AssetEndpoint   AssetKind = "endpoint" // a URL / HTTP route
	AssetCredential AssetKind = "credential"
)

// Asset is one node in the shared asset graph: something that exists about the
// target. Assets are deduplicated per company by (Kind, Value).
type Asset struct {
	ID        string            `json:"id"`
	CompanyID string            `json:"company_id"`
	Kind      AssetKind         `json:"kind"`
	Value     string            `json:"value"`
	Attrs     map[string]string `json:"attrs,omitempty"`
	// FirstTask records which task discovered the asset.
	FirstTask string    `json:"first_task,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// AssetEdge links two assets (e.g. a domain resolves-to a host, a host runs a
// service). Edges make the asset graph navigable.
type AssetEdge struct {
	ID        string `json:"id"`
	CompanyID string `json:"company_id"`
	FromID    string `json:"from_id"`
	ToID      string `json:"to_id"`
	// Relation is e.g. "resolves_to", "runs", "serves", "exposes".
	Relation  string    `json:"relation"`
	CreatedAt time.Time `json:"created_at"`
}

// ---------------------------------------------------------------------------
// Tasks and the exploration graph (the "what was tried" graph)
// ---------------------------------------------------------------------------

// TaskState is the lifecycle of an engagement task.
type TaskState string

const (
	TaskPending  TaskState = "pending"
	TaskRunning  TaskState = "running"
	TaskBlocked  TaskState = "blocked" // waiting on operator approval
	TaskPaused   TaskState = "paused"  // stopped by the operator; resumable
	TaskDone     TaskState = "done"
	TaskFailed   TaskState = "failed"
	TaskCanceled TaskState = "canceled"
)

// Task is one autonomous engagement run against a scope, driven by a goal.
type Task struct {
	ID        string    `json:"id"`
	CompanyID string    `json:"company_id"`
	Goal      string    `json:"goal"`
	State     TaskState `json:"state"`
	// LLMProfile names the model profile the engine should drive this task with.
	LLMProfile string `json:"llm_profile"`
	// AgentProfile names the agent persona that drives this task (its
	// instructions + default skills are applied). Empty = the generic operator.
	AgentProfile string `json:"agent_profile,omitempty"`
	// Skills are the enabled skill IDs offered to the agent for this task.
	Skills []string `json:"skills,omitempty"`
	// Budget caps autonomous spend so a run cannot loop forever.
	Budget Budget `json:"budget"`
	// Spent tracks consumption against Budget.
	Spent Budget `json:"spent"`
	// AutoApprove, when true, approves future guard "needs approval" actions for
	// this task automatically instead of pausing for the operator. Hard denies
	// (destruction/DoS/mass-targeting) and scope are still enforced.
	AutoApprove bool `json:"auto_approve"`
	// Phase is the current methodology phase (recon → vuln → exploit → lateral →
	// privesc → reporting). Empty means recon (the start).
	Phase Phase `json:"phase,omitempty"`
	// SourceDir is an authorized source-code tree to statically analyze (SAST)
	// before dynamic testing. When set, the task starts in the code-review phase.
	SourceDir string `json:"source_dir,omitempty"`
	// SkipScopePrecheck turns off the sandbox's best-effort argv scope pre-check
	// for this task (it misfires on templated args / flag values). The egress
	// proxy still enforces scope at connection time.
	SkipScopePrecheck bool `json:"skip_scope_precheck,omitempty"`
	// FootholdAt is when the task first reached a foothold (advanced to the
	// exploitation phase or proved a high/critical finding). Zero = not yet.
	FootholdAt time.Time `json:"foothold_at,omitempty"`
	Error      string    `json:"error,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// Budget bounds a task's autonomous activity.
type Budget struct {
	// Turns is the maximum number of planner/worker LLM turns.
	Turns int `json:"turns"`
	// Tokens is the maximum number of LLM tokens (prompt + completion).
	Tokens int `json:"tokens"`
	// ToolCalls is the maximum number of tool executions.
	ToolCalls int `json:"tool_calls"`
	// WallClock is the maximum run duration.
	WallClock time.Duration `json:"wall_clock"`
}

// IntentState is the lifecycle of a single exploration node.
type IntentState string

const (
	IntentProposed IntentState = "proposed"
	IntentRunning  IntentState = "running"
	IntentBlocked  IntentState = "blocked"
	IntentDone     IntentState = "done"
	IntentFailed   IntentState = "failed"
	IntentSkipped  IntentState = "skipped"
)

// Intent is one node in a task's exploration graph: a concrete thing the
// planner decided to try, how it turned out, and why. Intents form a DAG via
// ParentID so the audit trail shows how the test advanced.
type Intent struct {
	ID       string `json:"id"`
	TaskID   string `json:"task_id"`
	ParentID string `json:"parent_id,omitempty"`
	// Summary is the planner's one-line description of the intent.
	Summary string `json:"summary"`
	// Rationale is why the planner chose it.
	Rationale string      `json:"rationale,omitempty"`
	State     IntentState `json:"state"`
	// Result is the worker's structured outcome once the intent has run.
	Result    string    `json:"result,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// ---------------------------------------------------------------------------
// Tool execution and evidence
// ---------------------------------------------------------------------------

// Command is one tool execution: the exact argv a worker ran, bounded by the
// sandbox, with its captured output. Commands are the primitive unit of
// evidence for everything the engine does.
type Command struct {
	ID       string   `json:"id"`
	TaskID   string   `json:"task_id"`
	IntentID string   `json:"intent_id,omitempty"`
	Argv     []string `json:"argv"`
	ExitCode int      `json:"exit_code"`
	Stdout   string   `json:"stdout"`
	Stderr   string   `json:"stderr"`
	// Duration is how long the command ran.
	Duration time.Duration `json:"duration"`
	// Truncated reports whether output was clipped to the capture limit.
	Truncated bool      `json:"truncated"`
	StartedAt time.Time `json:"started_at"`
}

// Severity grades a finding.
type Severity string

const (
	SevInfo     Severity = "info"
	SevLow      Severity = "low"
	SevMedium   Severity = "medium"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
)

// FindingState tracks a finding through verification.
// FindingKind separates static (SAST) findings from dynamic (DAST) ones.
type FindingKind string

const (
	FindingSAST FindingKind = "sast"
	FindingDAST FindingKind = "dast"
)

type FindingState string

const (
	FindingProposed  FindingState = "proposed"
	FindingConfirmed FindingState = "confirmed"
	FindingRetesting FindingState = "retesting"
	FindingResolved  FindingState = "resolved"
	FindingRejected  FindingState = "rejected"
)

// Finding is a vulnerability the engine believes it has demonstrated, bound to
// the assets it affects and the commands that prove it.
type Finding struct {
	ID        string       `json:"id"`
	CompanyID string       `json:"company_id"`
	TaskID    string       `json:"task_id"`
	Title     string       `json:"title"`
	Severity  Severity     `json:"severity"`
	State     FindingState `json:"state"`
	// Kind distinguishes a static (sast) finding from a dynamic (dast) one.
	// Empty is treated as dast for backward compatibility.
	Kind    FindingKind `json:"kind,omitempty"`
	Summary string      `json:"summary"`
	// Evidence quotes the exact output that justifies the finding.
	Evidence string `json:"evidence,omitempty"`
	// Effect is the observable predicate on the target that proves the finding is
	// real — impact, not an exit code ("a 500 with the file written is success; a
	// 200 with no effect is not"). E.g. "file /tmp/pwn exists (stat)", "DB name
	// leaked in response", "OOB DNS callback received".
	Effect string `json:"effect,omitempty"`
	// VerifyCmd is the command that checks the Effect predicate, so the finding
	// can be re-proved independently of the exploit that produced it.
	VerifyCmd string `json:"verify_cmd,omitempty"`
	// CVSS is the CVSS v3.1 vector and/or base score, e.g.
	// "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (9.8)".
	CVSS string `json:"cvss,omitempty"`
	// Remediation is the concrete fix recommended for this finding.
	Remediation string `json:"remediation,omitempty"`
	// Validates, on a DAST finding, is the SAST sink key ("<file>:<line>") it
	// proves dynamically — the structural SAST→DAST link. When set, the matching
	// SAST finding is marked confirmed.
	Validates string `json:"validates,omitempty"`
	// Fingerprint deduplicates equivalent findings across retests.
	Fingerprint string   `json:"fingerprint"`
	AssetIDs    []string `json:"asset_ids,omitempty"`
	// CommandIDs bind the finding to the tool executions that produced it.
	CommandIDs []string `json:"command_ids,omitempty"`
	// EvidenceIDs bind the finding to captured evidence records (e.g. the exact
	// HTTP request/response flow in the evidence ledger that proves it).
	EvidenceIDs []string  `json:"evidence_ids,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// RetestOutcome is the verdict of re-running a finding's proof.
type RetestOutcome string

const (
	// RetestReproduced means the issue still demonstrably exists.
	RetestReproduced RetestOutcome = "reproduced"
	// RetestFixed means the proof no longer reproduces the issue.
	RetestFixed RetestOutcome = "fixed"
	// RetestInconclusive means the retest could not decide (e.g. no commands
	// were safely re-runnable, or the judge was unavailable).
	RetestInconclusive RetestOutcome = "inconclusive"
	// RetestRunning marks a retest in progress.
	RetestRunning RetestOutcome = "running"
	// RetestError marks a retest that failed to execute.
	RetestError RetestOutcome = "error"
)

// Retest is one re-verification of a finding: the engine re-runs the commands
// that originally proved it, captures fresh evidence, and judges whether the
// issue still reproduces. Each retest keeps its own receipts.
type Retest struct {
	ID         string        `json:"id"`
	FindingID  string        `json:"finding_id"`
	TaskID     string        `json:"task_id"`
	Outcome    RetestOutcome `json:"outcome"`
	Note       string        `json:"note,omitempty"`
	CommandIDs []string      `json:"command_ids,omitempty"`
	// EvidenceIDs bind the retest to the fresh captured flows that justify it.
	EvidenceIDs []string  `json:"evidence_ids,omitempty"`
	By          string    `json:"by,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	FinishedAt  time.Time `json:"finished_at,omitempty"`
}

// CoverageStatus tracks a surface through the exploration frontier.
type CoverageStatus string

const (
	// CoveragePending is on the frontier: identified but not yet explored.
	CoveragePending CoverageStatus = "pending"
	// CoverageActive is being explored now.
	CoverageActive CoverageStatus = "active"
	// CoverageCovered has been explored (with a result note).
	CoverageCovered CoverageStatus = "covered"
	// CoverageSkipped was deliberately not explored (out of scope/charter/time).
	CoverageSkipped CoverageStatus = "skipped"
)

// CoverageItem is one surface in a task's exploration frontier: a concrete thing
// to probe (a host, endpoint, parameter, auth flow, ...) tagged by phase. The
// frontier makes exploration deliberate and lets the operator see progress and
// gaps rather than a flat list of intents.
type CoverageItem struct {
	ID     string `json:"id"`
	TaskID string `json:"task_id"`
	Label  string `json:"label"`
	// Kind is the phase/category, e.g. recon, web, auth, injection, lateral.
	Kind      string         `json:"kind,omitempty"`
	Status    CoverageStatus `json:"status"`
	Note      string         `json:"note,omitempty"`
	CreatedAt time.Time      `json:"created_at"`
	UpdatedAt time.Time      `json:"updated_at"`
}

// QuestionState tracks an operator side-question.
type QuestionState string

const (
	// QuestionPending is awaiting an operator answer.
	QuestionPending QuestionState = "pending"
	// QuestionAnswered has an operator answer and has resumed the task.
	QuestionAnswered QuestionState = "answered"
)

// Question is a side-question the agent asks the operator mid-run (beyond an
// approval gate): a decision, a credential hint, a clarification. The task
// pauses until the operator answers; the answer is injected back on resume.
type Question struct {
	ID         string        `json:"id"`
	TaskID     string        `json:"task_id"`
	Prompt     string        `json:"prompt"`
	Answer     string        `json:"answer,omitempty"`
	State      QuestionState `json:"state"`
	AnsweredBy string        `json:"answered_by,omitempty"`
	CreatedAt  time.Time     `json:"created_at"`
	AnsweredAt time.Time     `json:"answered_at,omitempty"`
}

// AgentProfile is a reusable worker persona: a role with its own instructions
// and default skills. The planner can dispatch a worker "as" a profile so the
// exploration is specialized (recon, web-app, exploitation review, ...) instead
// of one generic worker. Profiles are data an operator can edit, not code.
type AgentProfile struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Role is a one-line description shown to the planner when it chooses.
	Role string `json:"role"`
	// Instructions are appended to the worker's system prompt when dispatched
	// under this profile.
	Instructions string `json:"instructions"`
	// Skills are the default skill ids this profile applies.
	Skills    []string  `json:"skills,omitempty"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// LessonKind classifies a lesson learned across runs.
type LessonKind string

const (
	// LessonWorked is a technique/approach that proved effective.
	LessonWorked LessonKind = "worked"
	// LessonAvoid is a dead end or pitfall to skip next time.
	LessonAvoid LessonKind = "avoid"
	// LessonTip is a general note.
	LessonTip LessonKind = "tip"
)

// Lesson is reusable knowledge distilled from a run and recalled into future
// runs' prompts. Scope is a lowercase tag the lesson applies to ("generic", or a
// tech/target kind like "wordpress", "jboss"); a generic lesson always applies,
// a tagged one applies when its tag appears in the goal or known assets.
type Lesson struct {
	ID        string     `json:"id"`
	Scope     string     `json:"scope"`
	Kind      LessonKind `json:"kind"`
	Text      string     `json:"text"`
	Source    string     `json:"source,omitempty"` // task id it came from
	Uses      int        `json:"uses"`
	Enabled   bool       `json:"enabled"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

// ---------------------------------------------------------------------------
// Evidence ledger (tamper-evident "receipts")
// ---------------------------------------------------------------------------

// EvidenceKind enumerates what a ledger record holds.
type EvidenceKind string

const (
	// EvidenceTraffic is a captured HTTP request/response flow.
	EvidenceTraffic EvidenceKind = "traffic"
	// EvidenceBlob is any other preserved artifact.
	EvidenceBlob EvidenceKind = "blob"
	// EvidenceOOB is a recorded out-of-band interaction: an inbound callback a
	// target made to HUITZ's OOB webhook, proving a blind vulnerability.
	EvidenceOOB EvidenceKind = "oob"
)

// Evidence is one append-only, content-addressed, hash-chained record in a
// task's evidence ledger. The raw bytes are stored on disk by ContentSHA256;
// ChainHash links each record to the previous one so tampering is detectable,
// and Signature (when a signing key is configured) attests the chain head.
type Evidence struct {
	ID            string            `json:"id"`
	TaskID        string            `json:"task_id"`
	Seq           int               `json:"seq"`
	Kind          EvidenceKind      `json:"kind"`
	ContentSHA256 string            `json:"content_sha256"`
	PrevChain     string            `json:"prev_chain,omitempty"`
	ChainHash     string            `json:"chain_hash"`
	Signature     string            `json:"signature,omitempty"`
	Size          int64             `json:"size"`
	Meta          map[string]string `json:"meta,omitempty"`
	CreatedAt     time.Time         `json:"created_at"`
}

// ---------------------------------------------------------------------------
// Approvals and audit (the brakes)
// ---------------------------------------------------------------------------

// ApprovalState is the lifecycle of a human-in-the-loop gate.
type ApprovalState string

const (
	ApprovalPending  ApprovalState = "pending"
	ApprovalApproved ApprovalState = "approved"
	ApprovalDenied   ApprovalState = "denied"
	ApprovalExpired  ApprovalState = "expired"
)

// Approval is a request for operator sign-off before the engine runs an action
// the guardrails flagged as requiring a human. The task blocks until it is
// resolved.
type Approval struct {
	ID       string `json:"id"`
	TaskID   string `json:"task_id"`
	IntentID string `json:"intent_id,omitempty"`
	// Reason is why approval is required (e.g. "argv not on allowlist").
	Reason string `json:"reason"`
	// Argv is the command awaiting approval, when the gate is a tool call.
	Argv      []string      `json:"argv,omitempty"`
	State     ApprovalState `json:"state"`
	DecidedBy string        `json:"decided_by,omitempty"`
	CreatedAt time.Time     `json:"created_at"`
	DecidedAt *time.Time    `json:"decided_at,omitempty"`
}

// ---------------------------------------------------------------------------
// Web UI authentication
// ---------------------------------------------------------------------------

// User is a web-UI operator account.
type User struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"` // never serialized
	MFASecret    string `json:"-"` // never serialized
	MFAEnabled   bool   `json:"mfa_enabled"`
	// Role is "admin" (sees everything, manages users) or "member" (sees only
	// their own engagements; the rest of the platform is shared). Empty is treated
	// as admin for the legacy single-operator account.
	Role        string     `json:"role,omitempty"`
	MustChange  bool       `json:"must_change"`
	FailedCount int        `json:"-"`
	LockedUntil *time.Time `json:"-"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// IsAdmin reports whether the user has full access. Empty role = admin, so the
// legacy single-operator account keeps working after the role column is added.
func (u *User) IsAdmin() bool { return u != nil && (u.Role == "" || u.Role == "admin") }

// APIKey is a per-user credential for the HTTP API. Only the SHA-256 of the key
// is stored; the raw key is shown once at creation. A request authenticated with
// a member's key gets that member's role and ownership scope, exactly like the web.
type APIKey struct {
	ID     string `json:"id"`
	UserID string `json:"user_id"`
	Name   string `json:"name"`
	// Prefix is the first visible chars of the key, to identify it in the list.
	Prefix     string     `json:"prefix"`
	Hash       string     `json:"-"` // sha256 hex of the raw key; never serialized
	Revoked    bool       `json:"revoked"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// Session is an opaque server-side session. ID is the sha256 of the raw cookie
// token; the raw token is never stored.
type Session struct {
	ID         string    `json:"-"`
	UserID     string    `json:"user_id"`
	CSRFToken  string    `json:"-"`
	MFAPending bool      `json:"mfa_pending"`
	CreatedAt  time.Time `json:"created_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

// AuditEvent is one immutable line in the engagement's audit trail. Every
// autonomous decision, gate and tool call appends one.
type AuditEvent struct {
	ID        string `json:"id"`
	CompanyID string `json:"company_id,omitempty"`
	TaskID    string `json:"task_id,omitempty"`
	// Kind is a short machine key, e.g. "task.created", "tool.run",
	// "gate.denied", "approval.requested", "finding.proposed".
	Kind    string            `json:"kind"`
	Message string            `json:"message"`
	Fields  map[string]string `json:"fields,omitempty"`
	At      time.Time         `json:"at"`
}

// ---------------------------------------------------------------------------
// Out-of-band (OOB) interactions
// ---------------------------------------------------------------------------

// OOBToken is a unique correlation handle the agent plants in a blind payload.
// Each token is registered with the reason it is testing (e.g. "blind SSRF via
// Location header on /fetch") so that when a target calls back, the resulting
// finding records why the probe was placed.
type OOBToken struct {
	Token     string    `json:"token"`
	TaskID    string    `json:"task_id"`
	CompanyID string    `json:"company_id"`
	Reason    string    `json:"reason"`
	CreatedAt time.Time `json:"created_at"`
}

// OOBInteraction is one inbound callback a target made to the OOB webhook: proof
// that a blind/out-of-band vulnerability fired. It is bound to the token (and so
// to the task and reason) and to the evidence-ledger record that preserves the
// raw request.
type OOBInteraction struct {
	ID         string    `json:"id"`
	Token      string    `json:"token"`
	TaskID     string    `json:"task_id"`
	Reason     string    `json:"reason"`
	Proto      string    `json:"proto"` // "http" / "https"
	Method     string    `json:"method"`
	Path       string    `json:"path"`
	RemoteAddr string    `json:"remote_addr"`
	UserAgent  string    `json:"user_agent,omitempty"`
	BodySHA256 string    `json:"body_sha256,omitempty"`
	EvidenceID string    `json:"evidence_id,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// ---------------------------------------------------------------------------
// Runtime settings (web-configurable)
// ---------------------------------------------------------------------------

// LLMSettings is a web-configurable LLM profile that overrides the startup
// environment configuration at runtime. It is stored in the settings table.
// The APIKey is secret and never rendered back to the UI.
type LLMSettings struct {
	// Provider is "anthropic", "openai" (OpenAI-compatible) or "ollama".
	Provider string `json:"provider"`
	// BaseURL overrides the provider default (gateways / Ollama / NVIDIA NIM).
	BaseURL string `json:"base_url,omitempty"`
	// Model is the model identifier.
	Model string `json:"model"`
	// APIKey authenticates to the provider. Secret.
	APIKey string `json:"api_key,omitempty"`
	// MaxTokens caps a single completion (0 = provider/default).
	MaxTokens int `json:"max_tokens,omitempty"`
	// UpdatedAt records when the override was last saved.
	UpdatedAt time.Time `json:"updated_at,omitempty"`
}

// LLMProfile is one named entry in the web-configured LLM pool. Two or more
// profiles with different roles (e.g. a strong "planner" and a fast local
// "worker") let the engine route each role to a different model, with health
// tracking and failover. A single-profile pool behaves like a plain override.
type LLMProfile struct {
	// Name identifies the profile in the panel and audit log.
	Name string `json:"name"`
	// Provider is "anthropic", "openai" (OpenAI-compatible) or "ollama".
	Provider string `json:"provider"`
	// BaseURL overrides the provider default (gateways / Ollama / NVIDIA NIM).
	BaseURL string `json:"base_url,omitempty"`
	// Model is the model identifier.
	Model string `json:"model"`
	// APIKey authenticates to the provider. Secret; never rendered back.
	APIKey string `json:"api_key,omitempty"`
	// MaxTokens caps a single completion (0 = provider/default).
	MaxTokens int `json:"max_tokens,omitempty"`
	// Roles this profile may serve: any of "planner", "worker", "judge", "any".
	// Empty means "any".
	Roles []string `json:"roles,omitempty"`
	// Priority orders candidates for a role; lower is preferred.
	Priority int `json:"priority,omitempty"`
	// Disabled, when true, keeps the profile saved but out of the active pool, so
	// the operator can toggle a model without deleting its config. (JSON omits it
	// when false so existing saved profiles default to enabled.)
	Disabled bool `json:"disabled,omitempty"`
}

// Directive is a free-form steering message the operator sends to a running task
// (a "chat" to command the context: add a hint, redirect focus, hand over a
// credential). It is injected into the agent's context on its next turn; it does
// not block. Unlike a Question it needs no answer and is operator-initiated.
type Directive struct {
	ID        string    `json:"id"`
	TaskID    string    `json:"task_id"`
	Text      string    `json:"text"`
	By        string    `json:"by,omitempty"`
	Consumed  bool      `json:"consumed"`
	CreatedAt time.Time `json:"created_at"`
}

// ---------------------------------------------------------------------------
// Methodology: phases, transitions and conclusions ("truths")
// ---------------------------------------------------------------------------

// Phase is a stage of the engagement methodology. The engine walks them in
// order; between stages the agent must reason about what it learned and plan
// what the next stage needs.
type Phase string

const (
	PhaseCodeReview Phase = "code-review"      // SAST: static source-code review
	PhaseRecon      Phase = "recon"            // reconnaissance / enumeration
	PhaseVuln       Phase = "vuln-analysis"    // vulnerability analysis
	PhaseExploit    Phase = "exploitation"     // exploitation
	PhaseLateral    Phase = "lateral-movement" // lateral movement
	PhasePrivesc    Phase = "privesc"          // privilege escalation
	PhaseReporting  Phase = "reporting"        // wrap-up / reporting
)

// MethodologyPhases is the ordered pipeline the engine follows. Code review runs
// first when a source tree is attached (SAST), then its findings are validated
// dynamically before the normal pentest flow.
var MethodologyPhases = []Phase{PhaseCodeReview, PhaseRecon, PhaseVuln, PhaseExploit, PhaseLateral, PhasePrivesc, PhaseReporting}

// PhaseLabel is a human label for a phase.
func PhaseLabel(p Phase) string {
	switch p {
	case PhaseCodeReview:
		return "Code review (SAST)"
	case PhaseRecon:
		return "Reconnaissance"
	case PhaseVuln:
		return "Vulnerability analysis"
	case PhaseExploit:
		return "Exploitation"
	case PhaseLateral:
		return "Lateral movement"
	case PhasePrivesc:
		return "Privilege escalation"
	case PhaseReporting:
		return "Reporting"
	default:
		return string(p)
	}
}

// NextPhase returns the phase after p in the methodology, or "" at the end.
func NextPhase(p Phase) Phase {
	for i, ph := range MethodologyPhases {
		if ph == p && i+1 < len(MethodologyPhases) {
			return MethodologyPhases[i+1]
		}
	}
	return ""
}

// ValidPhase reports whether p is a known methodology phase.
func ValidPhase(p Phase) bool {
	for _, ph := range MethodologyPhases {
		if ph == p {
			return true
		}
	}
	return false
}

// PhaseTransition records the agent moving from one methodology phase to the
// next: the reasoning for advancing and the plan for what the new phase needs.
// These are the edges of the decision graph between phases.
type PhaseTransition struct {
	ID        string    `json:"id"`
	TaskID    string    `json:"task_id"`
	From      Phase     `json:"from"`
	To        Phase     `json:"to"`
	Rationale string    `json:"rationale"` // why advance now (what we learned)
	Plan      string    `json:"plan"`      // what the next phase needs / will do
	CreatedAt time.Time `json:"created_at"`
}

// Conclusion is a validated "truth" the agent derived from gathered information:
// a fact it is confident enough to build on (an open port, a confirmed tech, a
// valid credential, a reachable internal host). Conclusions are the durable
// knowledge that carries across phases and into the report.
// HypothesisState tracks the lifecycle of a conclusion treated as a hypothesis.
type HypothesisState string

const (
	HypOpen          HypothesisState = "open"
	HypInvestigating HypothesisState = "investigating"
	HypConfirmed     HypothesisState = "confirmed"
	HypDisproved     HypothesisState = "disproved"
	HypStale         HypothesisState = "stale"
)

type Conclusion struct {
	ID        string `json:"id"`
	TaskID    string `json:"task_id"`
	CompanyID string `json:"company_id"`
	Phase     Phase  `json:"phase"`
	// Statement is the conclusion itself, phrased as a fact.
	Statement string `json:"statement"`
	// Confidence is the agent's confidence: "confirmed", "likely", "tentative".
	Confidence string `json:"confidence"`
	// Basis is the evidence/reasoning the conclusion rests on.
	Basis string `json:"basis,omitempty"`
	// Probability is the belief P(true) ∈ [0,1]. Seeded from confidence
	// (confirmed=0.95, likely=0.7, tentative=0.4). High-entropy conclusions
	// (near 0.5) are prioritized for investigation by the planner.
	Probability float64 `json:"probability"`
	// HypState tracks the hypothesis lifecycle: open → investigating →
	// confirmed or disproved. "stale" = expired without resolution.
	HypState HypothesisState `json:"hyp_state,omitempty"`
	// TTLTurns is how many planner turns the hypothesis survives without new
	// evidence before going stale (0 = unlimited, default for confirmed facts).
	TTLTurns int `json:"ttl_turns,omitempty"`
	// TurnsAlive counts turns since creation/last update. The planner
	// increments it each cycle and marks stale hypotheses.
	TurnsAlive int       `json:"turns_alive,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at,omitempty"`
}

// ChainStatus tracks a step of the attack chain.
type ChainStatus string

const (
	ChainPlanned ChainStatus = "planned" // intended, not yet attempted
	ChainDone    ChainStatus = "done"    // achieved (a proven step)
	ChainBlocked ChainStatus = "blocked" // attempted, could not achieve
)

// ChainStep is one step of an exploitation scenario the brain designs and proves,
// e.g. "LFI read /etc/passwd" → "read app config, got DB creds" → "upload JSP
// webshell" → "RCE: whoami". The ordered steps make the adversary's path explicit
// and visualizable, instead of a loose set of findings.
type ChainStep struct {
	ID        string      `json:"id"`
	TaskID    string      `json:"task_id"`
	CompanyID string      `json:"company_id"`
	Seq       int         `json:"seq"`
	Label     string      `json:"label"`
	Status    ChainStatus `json:"status"`
	// Detail is the how/evidence for the step (command, effect, finding id).
	Detail    string    `json:"detail,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// LootKind classifies a piece of loot an adversary gathers after gaining access.
type LootKind string

const (
	LootCredential LootKind = "credential" // a username/password, hash, API key
	LootToken      LootKind = "token"      // a session/JWT/OAuth token
	LootPath       LootKind = "path"       // a critical file/path/mount
	LootLog        LootKind = "log"        // a relevant log excerpt
	LootHostInfo   LootKind = "hostinfo"   // OS/user/network/system info
	LootSecret     LootKind = "secret"     // other secret (config value, key)
)

// Loot is intelligence harvested from a compromised target: credentials, tokens,
// critical paths, logs and system info — what a persistent adversary collects to
// enable the next step and to evidence impact. It lives in the engagement store
// (local), is scope-bound, and is never exfiltrated outside the authorized scope.
type Loot struct {
	ID        string   `json:"id"`
	TaskID    string   `json:"task_id"`
	CompanyID string   `json:"company_id"`
	Kind      LootKind `json:"kind"`
	// Value is the loot itself (e.g. "admin:S3cr3t!", "/etc/shadow readable").
	Value string `json:"value"`
	// Source is where it came from (host, file, command, finding).
	Source string `json:"source,omitempty"`
	// Notes is any extra context (why it matters, how it was obtained).
	Notes     string    `json:"notes,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// DeadEnd is a command primitive that already failed deterministically in a task
// (refused by scope/guard, not installed, bad format). The engine blocks a
// repeat so the agent — and sibling workers / a later resume — do not re-run it.
type DeadEnd struct {
	Key       string    `json:"key"`
	Reason    string    `json:"reason"`
	Hits      int       `json:"hits"`
	UpdatedAt time.Time `json:"updated_at"`
}
