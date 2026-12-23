// Package sandbox executes catalog tools under bounds: a wall-clock timeout,
// a capture cap on output, and a best-effort scope pre-check on any target
// found in the argv. In Phase 1 execution is a local subprocess, so the
// authoritative network boundary is not yet enforced here — the guard (argv
// allow/deny/approval) and the AllowExec switch are the primary brakes, and
// the scope pre-check rejects commands whose argv names an out-of-scope host.
// A Docker backend with a scope-enforcing egress proxy is the Phase 2 upgrade;
// Runner is the seam for it.
package sandbox

import (
	"context"
	"errors"
	"net/netip"
	"os/exec"
	"strings"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/scope"
)

// Request is one tool execution.
type Request struct {
	TaskID   string
	IntentID string
	Argv     []string
	// Timeout bounds the run; <=0 uses DefaultTimeout.
	Timeout time.Duration
	// OnOutput, when set, is called with each chunk of live output as the command
	// runs ("stdout" or "stderr"). It enables real-time streaming to the UI. The
	// full output is still captured into the recorded Command regardless.
	OnOutput func(stream string, chunk []byte)
	// SkipScopeCheck turns off the argv scope pre-check for this request (the
	// operator opted out per task). The egress proxy still enforces scope.
	SkipScopeCheck bool
}

// Result is the captured outcome.
type Result struct {
	Command domain.Command
	// Refused is set with a reason when the sandbox declined to run (scope,
	// exec disabled). Refused runs still return a Command with ExitCode -1 so
	// the audit trail records the attempt.
	Refused string
}

const (
	// DefaultTimeout bounds a single tool run.
	DefaultTimeout = 5 * time.Minute
	// MaxTimeout is the hard ceiling.
	MaxTimeout = 20 * time.Minute
	// captureCap limits stdout/stderr stored per stream.
	captureCap = 256 << 10 // 256 KiB
)

// Runner executes requests.
type Runner interface {
	Run(ctx context.Context, req Request) (Result, error)
}

// LocalRunner runs tools as local subprocesses. HUITZ is intended to run
// natively on the operator's Kali host and reuse its installed suite, so this
// is the primary runner. It hardens execution with a per-task working
// directory, a scrubbed environment, resource limits, optional privilege drop
// to an unprivileged user, and an optional firejail/bwrap wrapper.
type LocalRunner struct {
	// AllowExec gates real execution. When false, every Run is refused (safe
	// default for a fresh install / dry runs).
	AllowExec bool
	// Policy is the scope policy for the owning company; argv targets are
	// checked against it. Nil disables the pre-check (not recommended).
	Policy *scope.Policy
	// ScopePrecheck gates the best-effort argv scope pre-check. When false it is
	// skipped (the heuristic misfires on templated args / odd flags); the egress
	// proxy still enforces scope at connection time.
	ScopePrecheck bool
	// DataDir is the base for per-task working directories. Empty uses a
	// temp dir per run.
	DataDir string
	// RunUser, when set and HUITZ is root, is the user tools are dropped to.
	RunUser string
	// Wrap selects an isolation wrapper: "", "none", "firejail", "bwrap" or
	// "auto".
	Wrap string
	// Privileged, when true, means the host grants raw-socket tools their
	// capabilities (file caps / NoNewPrivileges off). bwrap/firejail strip caps
	// and refuse to start under inherited caps ("unexpected capabilities"), so
	// the isolation wrapper is skipped in this mode.
	Privileged bool
	// ExtraEnv is appended to the scrubbed environment of every spawned tool.
	// The engine uses it to point HTTP(S)_PROXY and the CA-trust variables at the
	// task's scope-enforcing egress proxy, so tool traffic is captured as
	// evidence and out-of-scope egress is blocked at the network layer.
	ExtraEnv []string
}

// Run executes the request under its bounds.
func (r *LocalRunner) Run(ctx context.Context, req Request) (Result, error) {
	cmd := domain.Command{
		TaskID:    req.TaskID,
		IntentID:  req.IntentID,
		Argv:      req.Argv,
		ExitCode:  -1,
		StartedAt: time.Now().UTC(),
	}
	if len(req.Argv) == 0 {
		return Result{Command: cmd, Refused: "empty argv"}, nil
	}

	// Scope pre-check on any host/URL token in the argv (best-effort; the egress
	// proxy is the authoritative runtime check). Skippable when it misfires.
	if r.Policy != nil && r.ScopePrecheck && !req.SkipScopeCheck {
		for _, host := range ExtractTargets(req.Argv) {
			if d := r.Policy.AllowHost(host); !d.Allowed {
				cmd.Stderr = "sandbox refused: " + d.Reason
				return Result{Command: cmd, Refused: d.Reason}, nil
			}
		}
	}

	if !r.AllowExec {
		cmd.Stderr = "tool execution is disabled (HUITZ_ALLOW_TOOL_EXEC=0)"
		return Result{Command: cmd, Refused: "execution disabled"}, nil
	}

	timeout := req.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if timeout > MaxTimeout {
		timeout = MaxTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Build the hardened command: wrappers (rlimits, optional firejail/bwrap)
	// in front of the real argv, a per-task working dir, a scrubbed env, and a
	// privilege drop when configured. The recorded Command keeps the original
	// argv so the audit trail shows the real tool invocation, not the wrappers.
	workdir := r.workdir(req.TaskID)
	finalArgv := r.wrapArgv(req.Argv, int(timeout.Seconds()))

	start := time.Now()
	ec := exec.CommandContext(runCtx, finalArgv[0], finalArgv[1:]...)
	ec.Dir = workdir
	ec.Env = append(scrubbedEnv(workdir), r.ExtraEnv...)
	r.applyIsolation(ec) // platform-specific: process group + privilege drop
	var out, errbuf capBuffer
	out.cap, errbuf.cap = captureCap, captureCap
	// When a streaming sink is set, tee each stream to it as the command runs so
	// the UI shows partial output live; the capBuffer still records the full text.
	if req.OnOutput != nil {
		ec.Stdout = &teeWriter{cap: &out, sink: req.OnOutput, stream: "stdout"}
		ec.Stderr = &teeWriter{cap: &errbuf, sink: req.OnOutput, stream: "stderr"}
	} else {
		ec.Stdout = &out
		ec.Stderr = &errbuf
	}
	runErr := ec.Run()
	cmd.Duration = time.Since(start)
	cmd.Stdout = out.String()
	cmd.Stderr = errbuf.String()
	cmd.Truncated = out.truncated || errbuf.truncated

	switch {
	case runErr == nil:
		cmd.ExitCode = 0
	case errors.Is(runCtx.Err(), context.DeadlineExceeded):
		cmd.ExitCode = 124
		if cmd.Stderr == "" {
			cmd.Stderr = "timed out after " + timeout.String()
		}
	default:
		var ee *exec.ExitError
		if errors.As(runErr, &ee) {
			cmd.ExitCode = ee.ExitCode()
		} else {
			// Program not found or not executable: report, do not crash.
			cmd.ExitCode = 127
			if cmd.Stderr == "" {
				cmd.Stderr = runErr.Error()
			}
		}
	}
	return Result{Command: cmd}, nil
}

// ExtractTargets pulls candidate host names and IPs out of an argv so the scope
// pre-check can vet them. It recognizes bare hosts/IPs and URLs; it is
// deliberately conservative (flags and non-host tokens are ignored).
// shellStaticHost reduces a host token that embeds a shell variable to the
// static domain suffix the scope pre-check can actually evaluate. In session
// mode the agent writes loops like `curl http://${sub}.achemex.com`; the literal
// token "${sub}.achemex.com" is not a host, so the pre-check would reject every
// iteration even when the engagement authorizes *.achemex.com. We drop the
// variable part and keep the static suffix ("achemex.com"), which a wildcard or
// apex rule admits. This is only a PRE-check: the scope-enforcing egress proxy
// still validates each real connection at runtime once the shell expands the
// variable, so reducing here never widens what can actually be reached. A token
// with no static suffix (e.g. "${host}") reduces to "" and is skipped (nothing
// to verify ahead of time; the proxy remains the backstop).
func shellStaticHost(h string) string {
	if !strings.Contains(h, "$") {
		return h
	}
	// Keep the text after the last shell variable: ${name} or $name.
	last := 0
	for i := 0; i < len(h); i++ {
		if h[i] != '$' {
			continue
		}
		if i+1 < len(h) && h[i+1] == '{' {
			if end := strings.IndexByte(h[i:], '}'); end >= 0 {
				last = i + end + 1
				i = last - 1
				continue
			}
		}
		// $name: skip the variable-name run.
		j := i + 1
		for j < len(h) && (h[j] == '_' || (h[j] >= 'a' && h[j] <= 'z') || (h[j] >= 'A' && h[j] <= 'Z') || (h[j] >= '0' && h[j] <= '9')) {
			j++
		}
		last = j
		i = j - 1
	}
	rest := strings.TrimPrefix(h[last:], ".")
	// If anything static remains before a '$' too (e.g. "achemex.com${x}"), the
	// suffix is empty; refuse to guess and return "" so the pre-check skips it.
	if strings.Contains(rest, "$") || rest == "" {
		return ""
	}
	return rest
}

// isPlausibleHost is the final gate before a token is treated as a scope target.
// A real host is an IP, or a dotted domain that is not a filename. This rejects
// the flood of non-host tokens the heuristic would otherwise pick up from flag
// values — header names/values (-H "User-Agent: ..."), user:pass (-u), form data
// (-d), UA fragments ("rv:11.0"), etc. — which produced bogus
// "host not in scope: user-agent" refusals. The egress proxy is the
// authoritative runtime check, so skipping an ambiguous token here is safe.
func isPlausibleHost(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	// A domain: dotted labels of [a-z0-9-] with an alphabetic TLD. This rejects
	// version numbers ("5.0", "537.36"), punctuation fragments ("10.0;") and
	// non-host flag values, while admitting real hosts like crt.sh or
	// sub.example.co.uk. (Bare tokens are additionally filename-filtered by
	// looksLikeHost; URL authorities are not, so crt.sh is kept.)
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return false
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return false
	}
	for _, r := range tld {
		if !(r >= 'a' && r <= 'z') {
			return false
		}
	}
	for _, l := range labels {
		if l == "" {
			return false
		}
		for _, r := range l {
			if !(r == '-' || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')) {
				return false
			}
		}
	}
	return true
}

func ExtractTargets(argv []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || seen[h] || !isPlausibleHost(h) {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	for _, raw := range argv[1:] {
		if raw == "" || strings.HasPrefix(raw, "-") {
			continue
		}
		// A single argv token may pack several targets separated by commas or
		// whitespace (e.g. httpx's `-l http://h:80,http://h:443,...`). Split so
		// each URL/host is parsed on its own instead of being mangled into one
		// bogus token like "186.241.79.147:80,http:".
		for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
		}) {
			if tok == "" || strings.HasPrefix(tok, "-") {
				continue
			}
			if i := strings.Index(tok, "://"); i >= 0 {
				rest := tok[i+3:]
				rest = strings.TrimPrefix(rest, "//")
				host := rest
				if j := strings.IndexAny(rest, "/?#"); j >= 0 {
					host = rest[:j]
				}
				if at := strings.LastIndex(host, "@"); at >= 0 {
					host = host[at+1:]
				}
				host = strings.Trim(host, "[]")
				if h, _, err := splitHostMaybePort(host); err == nil {
					host = h
				}
				add(shellStaticHost(host))
				continue
			}
			tok = shellStaticHost(tok)
			if looksLikeHost(tok) {
				h := tok
				if hh, _, err := splitHostMaybePort(tok); err == nil {
					h = hh
				}
				add(strings.Trim(h, "[]"))
			}
		}
	}
	return out
}

func looksLikeHost(tok string) bool {
	// A token with a dot or colon and no path/space that isn't a flag.
	if strings.ContainsAny(tok, " \t/\\,") {
		return false
	}
	if !(strings.Contains(tok, ".") || strings.Contains(tok, ":")) {
		return false
	}
	// Don't mistake a filename for a host: wordlists, output files and extension
	// lists (e.g. "common.txt", "report.json") look domain-shaped but are not
	// network targets. The scope pre-check is best-effort; the egress proxy is the
	// authoritative network gate, so skipping an ambiguous token is safe.
	if isFilenameLike(tok) {
		return false
	}
	return true
}

// fileExtensions are suffixes that mark a token as a filename, not a host. Note
// some double as TLDs (.zip, .sh); the egress proxy still enforces real scope, so
// treating these as files in the best-effort pre-check is the safer default.
var fileExtensions = map[string]bool{
	"txt": true, "html": true, "htm": true, "php": true, "asp": true, "aspx": true,
	"jsp": true, "js": true, "json": true, "xml": true, "yaml": true, "yml": true,
	"csv": true, "tsv": true, "bak": true, "zip": true, "tar": true, "gz": true,
	"tgz": true, "conf": true, "cfg": true, "cnf": true, "ini": true, "log": true,
	"md": true, "pdf": true, "png": true, "jpg": true, "jpeg": true, "gif": true,
	"svg": true, "sh": true, "py": true, "rb": true, "pl": true, "out": true,
	"bin": true, "db": true, "sqlite": true, "pcap": true, "lst": true, "list": true,
	"dic": true, "wordlist": true, "map": true, "cache": true, "tmp": true,
}

func isFilenameLike(tok string) bool {
	i := strings.LastIndex(tok, ".")
	if i < 0 || i == len(tok)-1 {
		return false
	}
	return fileExtensions[strings.ToLower(tok[i+1:])]
}

// splitHostMaybePort splits host:port, tolerating a bare host (no port).
func splitHostMaybePort(s string) (host, port string, err error) {
	// IPv6 literal with brackets.
	if strings.HasPrefix(s, "[") {
		if i := strings.LastIndex(s, "]"); i >= 0 {
			host = s[1:i]
			if strings.HasPrefix(s[i+1:], ":") {
				port = s[i+2:]
			}
			return host, port, nil
		}
	}
	// Exactly one colon → host:port; more colons → bare IPv6.
	if strings.Count(s, ":") == 1 {
		h, p, found := strings.Cut(s, ":")
		if found {
			return h, p, nil
		}
	}
	return s, "", errors.New("no port")
}

// capBuffer accumulates up to cap bytes, flagging truncation.
type capBuffer struct {
	buf       []byte
	cap       int
	truncated bool
}

// teeWriter captures output into a capBuffer and forwards a copy of each chunk to
// a streaming sink. Writes from exec happen on one goroutine per stream.
type teeWriter struct {
	cap    *capBuffer
	sink   func(stream string, chunk []byte)
	stream string
}

func (t *teeWriter) Write(p []byte) (int, error) {
	n, err := t.cap.Write(p)
	if t.sink != nil && len(p) > 0 {
		// Copy: the sink may outlive this call's buffer.
		c := make([]byte, len(p))
		copy(c, p)
		t.sink(t.stream, c)
	}
	return n, err
}

func (c *capBuffer) Write(p []byte) (int, error) {
	if len(c.buf) >= c.cap {
		c.truncated = true
		return len(p), nil // discard but report full write to the process
	}
	room := c.cap - len(c.buf)
	if len(p) > room {
		c.buf = append(c.buf, p[:room]...)
		c.truncated = true
	} else {
		c.buf = append(c.buf, p...)
	}
	return len(p), nil
}

func (c *capBuffer) String() string { return string(c.buf) }
