// Package config loads HUITZ's runtime configuration from environment
// variables (with sane defaults) and exposes it as a single struct. No
// credential value is ever logged; callers log Redacted() instead.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
)

// Config is the effective configuration for a HUITZ process.
// defaultReconHosts are well-known read-only OSINT/recon sources the agent may
// query during recon (certificate transparency, archive, DoH, passive DNS).
var defaultReconHosts = []string{
	"crt.sh", "web.archive.org", "archive.org",
	"otx.alienvault.com", "api.certspotter.com", "certspotter.com",
	"dns.google", "cloudflare-dns.com", "rdap.org",
	"hackertarget.com", "rapiddns.io", "urlscan.io",
}

// parseReconHosts reads HUITZ_RECON_HOSTS (comma-separated). Unset uses the
// default list; an explicit empty value ("") allows none.
func parseReconHosts(v string) []string {
	if _, set := os.LookupEnv("HUITZ_RECON_HOSTS"); !set {
		return defaultReconHosts
	}
	var out []string
	for _, h := range strings.Split(v, ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// resolveSASTDir finds the bundled analyzer: an explicit path if set, else the
// first of the usual install locations that exists, else the dev default.
func resolveSASTDir(explicit string) string {
	if explicit != "" {
		return explicit
	}
	for _, c := range []string{"tools/sast-audit", "/opt/huitz/tools/sast-audit"} {
		if _, err := os.Stat(filepath.Join(c, "sast_audit.py")); err == nil {
			return c
		}
	}
	return "tools/sast-audit"
}

// defaultUserAgent is a generic, current desktop-browser User-Agent used for
// OpSec so all tools present a uniform, realistic identity instead of their
// tool-default (e.g. "sqlmap/1.x", "Nikto"). Operators override with
// HUITZ_USER_AGENT, or set it empty to let each tool send its own.
const defaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

type Config struct {
	// Addr is the HTTP listen address, e.g. "127.0.0.1:8799".
	Addr string
	// DBPath is the SQLite database file.
	DBPath string
	// DataDir holds per-task artifacts (command output spills, exports).
	DataDir string
	// APIToken authenticates API clients. Empty means a token is generated at
	// startup and printed once (setup token).
	APIToken string
	// DefaultBudget bounds any task that does not set its own.
	DefaultBudget domain.Budget
	// LLM is the default provider profile.
	LLM LLMProfile
	// LLMPool is the optional set of named profiles the engine routes across by
	// role (planner/worker/judge). When empty, the default LLM profile serves
	// every role. Parsed from HUITZ_LLM_POOL (JSON array of profiles).
	LLMPool []LLMProfile
	// AllowToolExec gates real tool execution. When false the sandbox refuses
	// to run anything (dry-run / safe default for a fresh install).
	AllowToolExec bool
	// RunUser, when set and HUITZ runs as root, is the unprivileged user tools
	// are dropped to before exec (recommended on Kali: a dedicated "huitz" user).
	RunUser string
	// SandboxWrap selects an optional isolation wrapper: "none" (default),
	// "firejail", "bwrap" or "auto" (use whichever is installed).
	SandboxWrap string
	// AllowPrefixes are operator-blessed argv prefixes that may run without
	// approval. Parsed from HUITZ_ALLOW_PREFIXES: prefixes separated by ';',
	// argv tokens within a prefix by spaces (e.g. "nmap -sT; httpx; curl -I").
	AllowPrefixes [][]string
	// EgressProxy, when true, runs each task behind a scope-enforcing MITM proxy
	// that records HTTP(S) tool traffic into the tamper-evident evidence ledger.
	// Default true; only active together with AllowToolExec.
	EgressProxy bool

	// ExecMode selects how run_tool executes commands:
	//   "sandbox" (default) — each command runs as an isolated one-shot process
	//     in a fresh, hardened subprocess (no shared state between commands).
	//   "session" — commands run in a single persistent shell per task, so state
	//     carries across them: working directory, exported variables, and
	//     background jobs (a listener started with a trailing "&" keeps running
	//     for later commands). Every command is still guard/scope vetted first.
	ExecMode string

	// Privileged indicates the host is set up to run raw-socket tools with the
	// needed capabilities (nmap SYN/UDP/OS scans, masscan) — see install-kali.sh
	// --privileged. It only changes guidance given to the agent; the actual
	// privilege comes from the host (file capabilities / systemd / sudoers).
	Privileged bool

	// AutoScopeSubdomains, when true (default), auto-expands scope to a subdomain
	// of an already-in-scope domain as recon discovers it, so a bare `example.com`
	// rule comes to cover `api.example.com`, `dev.example.com`, ... It never widens
	// to an unrelated registrable domain, and the never-list still blocks
	// reserved/internal addresses. Set HUITZ_AUTOSCOPE_SUBDOMAINS=0 to require the
	// operator to add each subdomain by hand.
	AutoScopeSubdomains bool

	// AutoCVEResearch, when true (default), auto-detects product+version pairs in
	// recon output (nmap -sV, whatweb, httpx, ...) and researches their CVEs /
	// exploits in the background, in parallel, as tentative intel. Set
	// HUITZ_AUTO_CVE_RESEARCH=0 to only research versions the model explicitly
	// records as conclusions.
	AutoCVEResearch bool

	// AllowPrivateRanges drops the RFC1918 / ULA private ranges from the never-list
	// so an AUTHORIZED INTERNAL pentest can scope a private target (10.x, 172.16.x,
	// 192.168.x). Default false (external engagement). loopback and
	// link-local/cloud-metadata stay blocked regardless. Set only for internal
	// engagements you are authorized to test.
	AllowPrivateRanges bool

	// ThrottleMS is the minimum milliseconds between tool runs against the SAME host
	// (0 = off). ThrottleJitterMS adds up to that many random extra milliseconds, so
	// requests are spaced and jittered — OPSEC: avoids hammering a target or tripping
	// rate-limits/WAFs, especially with parallel workers.
	ThrottleMS       int
	ThrottleJitterMS int

	// Notifications: alert the operator when a task reaches a foothold or a
	// high/critical finding lands. NotifyWebhook is a generic JSON POST target
	// (Slack/Discord/Mattermost compatible). SMTP* enable email. All optional.
	NotifyWebhook string
	SMTPHost      string
	SMTPPort      string
	SMTPUser      string
	SMTPPass      string
	SMTPFrom      string
	SMTPTo        string

	// Orchestrator selects how the engine drives a task: "single" (one agent
	// loop, the default) or "planner-worker" (a planner picks the next surface
	// from the coverage frontier and dispatches a bounded worker to explore it).
	Orchestrator string
	// WorkerToolCalls caps the tool calls one worker may spend before returning
	// to the planner (planner-worker mode only; 0 = a sensible default).
	WorkerToolCalls int

	// MaxParallelWorkers bounds how many workers the planner runs concurrently
	// when it dispatches several in one turn (planner-worker mode). Default 2.
	MaxParallelWorkers int

	// ItztliURL is the base URL of an ITZTLI endpoint manager (e.g.
	// https://mdm.example.com:8443). When set together with ItztliToken, the
	// engine can use ITZTLI as a post-exploitation command channel: list online
	// devices and run commands on them. Deploy/exec of the agent binary is
	// always operator-approved; once a session exists, the agent uses it like
	// any other tool under scope/guard/evidence.
	ItztliURL   string
	ItztliToken string
	// ItztliTLSPin is the SHA-256 SPKI pin for the ITZTLI server (optional;
	// required when the server uses a self-signed certificate).
	ItztliTLSPin string
	// ItztliInsecure skips TLS verification (lab use only).
	ItztliInsecure bool

	// MCPEnabled exposes a read-only Model Context Protocol endpoint at /mcp
	// (JSON-RPC 2.0, bearer-auth) so MCP clients can query engagements, assets,
	// findings and verify evidence. Tool execution is never exposed over MCP; it
	// stays behind HUITZ's scope/guard/approval. Default false.
	MCPEnabled bool

	// OOBEnabled starts the out-of-band interaction webhook: a separate,
	// UNAUTHENTICATED listener that targets can reach. The agent requests a
	// unique callback URL for a stated reason (a blind payload it is planting —
	// SSRF, blind SQLi/RCE, XXE, ...); when the target calls back, the inbound
	// request is recorded as tamper-evident evidence bound to the task, proving
	// the out-of-band vulnerability. Default false (it opens a public listener).
	OOBEnabled bool
	// OOBAddr is the listen address for the OOB webhook. It must be reachable by
	// the targets under test (so typically 0.0.0.0:<port> on an interface the
	// target can route to), which is why it is separate from the API listener.
	OOBAddr string
	// OOBPublicURL is the base URL embedded in OOB payloads (e.g.
	// "http://scanner.example:8800" or a tunnel URL). When empty it is derived
	// from OOBAddr. No path, no trailing slash.
	OOBPublicURL string

	// Web search gives the agent an open-internet knowledge lookup (research,
	// separate from the target and not scope-limited). Set a provider to enable
	// the web_search tool. Provider: tavily | serper | brave | searxng.
	SearchProvider string
	SearchAPIKey   string
	SearchURL      string // searxng base URL

	// EvidenceCapture controls which HTTP flows the egress proxy writes to the
	// evidence ledger: "interesting" (default — skip the 404 flood a content
	// brute-forcer makes), "all", or "2xx" (only successful responses).
	EvidenceCapture string

	// UserAgent is an OpSec control: when non-empty the egress proxy rewrites the
	// User-Agent header on every forwarded request to this value, so all tools
	// present one uniform, realistic identity instead of their tool-default. Set
	// HUITZ_USER_AGENT="" to disable and let each tool send its own.
	UserAgent string

	// SourceDir is an authorized source-code root the agent may statically analyze
	// (SAST) before the dynamic pentest. Empty disables SAST. The run_sast tool is
	// confined to this directory, so the agent cannot scan arbitrary paths.
	SourceDir string
	// SASTDir holds the bundled analyzer (sast_audit.py + data). Default resolves
	// to ./tools/sast-audit or /opt/huitz/tools/sast-audit.
	SASTDir string
	// SASTMinSeverity is the lowest severity the SAST pre-scan reports.
	SASTMinSeverity string

	// SandboxScopePrecheck gates the sandbox's best-effort argv scope pre-check.
	// It is a heuristic (it guesses hosts from the command line) and misfires on
	// templated args and tool-specific flags. Set HUITZ_SANDBOX_SCOPE_PRECHECK=0
	// to skip it; the scope-enforcing egress proxy then remains the real guard,
	// checking each actual connection at runtime. With BOTH this and the proxy
	// off there is NO scope enforcement.
	SandboxScopePrecheck bool

	// ReconHosts are read-only OSINT/recon sources (crt.sh, the Wayback Machine,
	// CT/DoH endpoints, ...) the agent may query even though they are not the
	// engagement target. They are reachable for lookups, never scanned. Override
	// with HUITZ_RECON_HOSTS (comma-separated); set empty to allow none.
	ReconHosts []string

	// Web UI.
	// WebEnabled serves the browser UI (default true).
	WebEnabled bool
	// CookieSecure sets the Secure flag on the session cookie. Enable it when
	// serving over HTTPS (behind a TLS-terminating proxy). Default false so the
	// cookie works over plain HTTP on localhost during setup.
	CookieSecure bool
	// ForcePasswordChange makes the seeded default account change its password
	// on first login (default true; best practice for a shipped default cred).
	ForcePasswordChange bool
	// DefaultUser / DefaultPass seed the first operator account when no user
	// exists yet.
	DefaultUser string
	DefaultPass string
}

// LLMProfile configures one model endpoint.
type LLMProfile struct {
	// Name identifies the profile in the pool (e.g. "planner", "fast-worker").
	Name string `json:"name,omitempty"`
	// Provider is "anthropic", "openai" (OpenAI-compatible) or "ollama".
	Provider string `json:"provider"`
	// BaseURL overrides the provider default (required for openai-compatible
	// gateways and Ollama).
	BaseURL string `json:"base_url,omitempty"`
	// Model is the model identifier.
	Model string `json:"model"`
	// APIKey authenticates to the provider. Secret.
	APIKey string `json:"api_key,omitempty"`
	// MaxTokens caps a single completion.
	MaxTokens int `json:"max_tokens,omitempty"`
	// Roles this profile may serve: any of "planner", "worker", "judge", "any".
	// Empty means "any".
	Roles []string `json:"roles,omitempty"`
	// Priority orders candidates for a role; lower is preferred. Default 0.
	Priority int `json:"priority,omitempty"`
}

// Redacted is a log-safe view of Config: secrets become "set"/"unset".
type Redacted struct {
	Addr          string `json:"addr"`
	DBPath        string `json:"db_path"`
	DataDir       string `json:"data_dir"`
	APIToken      string `json:"api_token"`
	LLMProvider   string `json:"llm_provider"`
	LLMModel      string `json:"llm_model"`
	LLMKey        string `json:"llm_key"`
	AllowToolExec bool   `json:"allow_tool_exec"`
}

// Redact returns a log-safe snapshot.
func (c Config) Redact() Redacted {
	r := Redacted{
		Addr:          c.Addr,
		DBPath:        c.DBPath,
		DataDir:       c.DataDir,
		APIToken:      secretState(c.APIToken),
		LLMProvider:   c.LLM.Provider,
		LLMModel:      c.LLM.Model,
		LLMKey:        secretState(c.LLM.APIKey),
		AllowToolExec: c.AllowToolExec,
	}
	return r
}

func secretState(s string) string {
	if strings.TrimSpace(s) == "" {
		return "unset"
	}
	return "set"
}

// Load builds a Config from the environment, applying defaults.
func Load() (Config, error) {
	c := Config{
		Addr:     env("HUITZ_ADDR", "127.0.0.1:8799"),
		DBPath:   env("HUITZ_DB", "huitz.db"),
		DataDir:  env("HUITZ_DATA_DIR", "huitz-data"),
		APIToken: strings.TrimSpace(os.Getenv("HUITZ_API_TOKEN")),
		DefaultBudget: domain.Budget{
			// A full phased engagement (recon → … → privesc) needs headroom,
			// especially with weaker models that spend turns without a tool call.
			Turns:     envInt("HUITZ_BUDGET_TURNS", 1000),
			Tokens:    envInt("HUITZ_BUDGET_TOKENS", 2000000),
			ToolCalls: envInt("HUITZ_BUDGET_TOOL_CALLS", 500),
			WallClock: time.Duration(envInt("HUITZ_BUDGET_WALL_MINUTES", 120)) * time.Minute,
		},
		LLM: LLMProfile{
			Provider:  strings.ToLower(env("HUITZ_LLM_PROVIDER", "anthropic")),
			BaseURL:   strings.TrimSpace(os.Getenv("HUITZ_LLM_BASE_URL")),
			Model:     env("HUITZ_LLM_MODEL", "claude-sonnet-4-5"),
			APIKey:    strings.TrimSpace(os.Getenv("HUITZ_LLM_API_KEY")),
			MaxTokens: envInt("HUITZ_LLM_MAX_TOKENS", 4096),
		},
		LLMPool:             parseLLMPool(os.Getenv("HUITZ_LLM_POOL")),
		AllowToolExec:       envBool("HUITZ_ALLOW_TOOL_EXEC", false),
		Privileged:          envBool("HUITZ_PRIVILEGED", false),
		AutoScopeSubdomains: envBool("HUITZ_AUTOSCOPE_SUBDOMAINS", true),
		AutoCVEResearch:     envBool("HUITZ_AUTO_CVE_RESEARCH", true),
		AllowPrivateRanges:  envBool("HUITZ_ALLOW_PRIVATE_RANGES", false),
		ThrottleMS:          envInt("HUITZ_THROTTLE_MS", 0),
		ThrottleJitterMS:    envInt("HUITZ_THROTTLE_JITTER_MS", 0),
		NotifyWebhook:       strings.TrimSpace(os.Getenv("HUITZ_NOTIFY_WEBHOOK")),
		SMTPHost:            strings.TrimSpace(os.Getenv("HUITZ_SMTP_HOST")),
		SMTPPort:            env("HUITZ_SMTP_PORT", "587"),
		SMTPUser:            strings.TrimSpace(os.Getenv("HUITZ_SMTP_USER")),
		SMTPPass:            os.Getenv("HUITZ_SMTP_PASS"),
		SMTPFrom:            strings.TrimSpace(os.Getenv("HUITZ_SMTP_FROM")),
		SMTPTo:              strings.TrimSpace(os.Getenv("HUITZ_SMTP_TO")),
		RunUser:             strings.TrimSpace(os.Getenv("HUITZ_RUN_USER")),
		SandboxWrap:         strings.ToLower(env("HUITZ_SANDBOX_WRAP", "none")),
		AllowPrefixes:       parsePrefixes(os.Getenv("HUITZ_ALLOW_PREFIXES")),
		EgressProxy:         envBool("HUITZ_EGRESS_PROXY", true),
		ExecMode:            strings.ToLower(env("HUITZ_EXEC_MODE", "sandbox")),

		Orchestrator:       strings.ToLower(env("HUITZ_ORCHESTRATOR", "single")),
		WorkerToolCalls:    envInt("HUITZ_WORKER_TOOL_CALLS", 6),
		MaxParallelWorkers: envInt("HUITZ_MAX_PARALLEL_WORKERS", 2),
		MCPEnabled:         envBool("HUITZ_MCP_ENABLED", false),

		OOBEnabled:   envBool("HUITZ_OOB_ENABLED", false),
		OOBAddr:      env("HUITZ_OOB_ADDR", "0.0.0.0:8800"),
		OOBPublicURL: strings.TrimRight(strings.TrimSpace(os.Getenv("HUITZ_OOB_PUBLIC_URL")), "/"),

		SearchProvider: strings.ToLower(env("HUITZ_SEARCH_PROVIDER", "duckduckgo")),
		SearchAPIKey:   strings.TrimSpace(os.Getenv("HUITZ_SEARCH_API_KEY")),
		SearchURL:      strings.TrimSpace(os.Getenv("HUITZ_SEARCH_URL")),

		EvidenceCapture: strings.ToLower(env("HUITZ_EVIDENCE_CAPTURE", "interesting")),
		UserAgent:       env("HUITZ_USER_AGENT", defaultUserAgent),

		SourceDir:            strings.TrimSpace(os.Getenv("HUITZ_SOURCE_DIR")),
		SASTDir:              resolveSASTDir(strings.TrimSpace(os.Getenv("HUITZ_SAST_DIR"))),
		SASTMinSeverity:      strings.ToLower(env("HUITZ_SAST_MIN_SEVERITY", "medium")),
		SandboxScopePrecheck: envBool("HUITZ_SANDBOX_SCOPE_PRECHECK", true),
		ReconHosts:           parseReconHosts(os.Getenv("HUITZ_RECON_HOSTS")),

		ItztliURL:      strings.TrimRight(strings.TrimSpace(os.Getenv("HUITZ_ITZTLI_URL")), "/"),
		ItztliToken:    strings.TrimSpace(os.Getenv("HUITZ_ITZTLI_TOKEN")),
		ItztliTLSPin:   strings.TrimSpace(os.Getenv("HUITZ_ITZTLI_TLS_PIN")),
		ItztliInsecure: envBool("HUITZ_ITZTLI_INSECURE", false),

		WebEnabled:          envBool("HUITZ_WEB_ENABLED", true),
		CookieSecure:        envBool("HUITZ_COOKIE_SECURE", false),
		ForcePasswordChange: envBool("HUITZ_FORCE_PASSWORD_CHANGE", true),
		DefaultUser:         env("HUITZ_DEFAULT_USER", "kd3n4"),
		DefaultPass:         env("HUITZ_DEFAULT_PASS", "kd3n4"),
	}
	if err := c.validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (c Config) validate() error {
	if c.Addr == "" {
		return errors.New("HUITZ_ADDR must not be empty")
	}
	switch c.LLM.Provider {
	case "anthropic", "openai", "ollama":
	default:
		return fmt.Errorf("HUITZ_LLM_PROVIDER %q is not one of anthropic, openai, ollama", c.LLM.Provider)
	}
	if c.DefaultBudget.Turns <= 0 {
		return errors.New("HUITZ_BUDGET_TURNS must be positive")
	}
	return nil
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func envInt(k string, def int) int {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// parseLLMPool parses HUITZ_LLM_POOL, a JSON array of LLM profiles. A malformed
// value yields an empty pool (the engine then falls back to the default LLM
// profile), so a typo never crashes startup.
func parseLLMPool(v string) []LLMProfile {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	var out []LLMProfile
	if err := json.Unmarshal([]byte(v), &out); err != nil {
		return nil
	}
	for i := range out {
		out[i].Provider = strings.ToLower(strings.TrimSpace(out[i].Provider))
	}
	return out
}

// parsePrefixes splits "nmap -sT; httpx; curl -I" into argv prefixes.
func parsePrefixes(v string) [][]string {
	var out [][]string
	for _, part := range strings.Split(v, ";") {
		fields := strings.Fields(part)
		if len(fields) > 0 {
			out = append(out, fields)
		}
	}
	return out
}

func envBool(k string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(k))) {
	case "1", "true", "on", "yes":
		return true
	case "0", "false", "off", "no":
		return false
	}
	return def
}
