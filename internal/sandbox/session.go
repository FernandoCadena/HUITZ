package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/scope"
)

// SessionManager keeps one persistent shell per task so commands share state —
// working directory, exported variables and background jobs — across run_tool
// calls, instead of each command running as an isolated one-shot process.
//
// The guard (allow/deny/approval) and the scope pre-check still vet every argv
// BEFORE it reaches a session, exactly as in one-shot mode; a session only
// changes how an already-approved command executes. Argv tokens are shell-quoted
// individually, so a token can never break out into the surrounding shell.
type SessionManager struct {
	mu       sync.Mutex
	sessions map[string]*session
	// ScopePrecheck gates the best-effort argv scope pre-check for session runs
	// (the egress proxy remains the runtime guard). Default true.
	ScopePrecheck bool
}

// NewSessionManager builds an empty manager.
func NewSessionManager() *SessionManager {
	return &SessionManager{sessions: map[string]*session{}, ScopePrecheck: true}
}

// Runner returns a Runner bound to a scope policy and the per-run extra
// environment (e.g. the egress-proxy variables). The returned runner shares the
// manager's persistent sessions.
func (m *SessionManager) Runner(allowExec bool, policy *scope.Policy, dataDir, runUser string, extraEnv []string) Runner {
	return &sessionRunner{
		mgr: m, allowExec: allowExec, policy: policy, scopePrecheck: m.ScopePrecheck,
		dataDir: dataDir, runUser: runUser, extraEnv: extraEnv,
	}
}

// CloseTask ends a task's session (its shell and any foreground job). Background
// jobs that were disowned keep running; ordinary jobs are killed with the shell.
func (m *SessionManager) CloseTask(taskID string) {
	m.mu.Lock()
	s := m.sessions[taskID]
	delete(m.sessions, taskID)
	m.mu.Unlock()
	if s != nil {
		s.close()
	}
}

// CloseAll ends every session (engine shutdown).
func (m *SessionManager) CloseAll() {
	m.mu.Lock()
	all := m.sessions
	m.sessions = map[string]*session{}
	m.mu.Unlock()
	for _, s := range all {
		s.close()
	}
}

func (m *SessionManager) getOrCreate(taskID, workdir string, env []string) (*session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.sessions[taskID]; ok && s.alive() {
		return s, nil
	}
	s, err := newSession(workdir, env)
	if err != nil {
		return nil, err
	}
	m.sessions[taskID] = s
	return s, nil
}

// sessionRunner is a Runner that executes in the task's persistent shell.
type sessionRunner struct {
	mgr           *SessionManager
	allowExec     bool
	policy        *scope.Policy
	scopePrecheck bool
	dataDir       string
	runUser       string
	extraEnv      []string
}

func (r *sessionRunner) Run(ctx context.Context, req Request) (Result, error) {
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

	// Same brakes as one-shot mode: scope pre-check on argv targets, then the
	// execution switch.
	if r.policy != nil && r.scopePrecheck && !req.SkipScopeCheck {
		for _, host := range ExtractTargets(req.Argv) {
			if d := r.policy.AllowHost(host); !d.Allowed {
				cmd.Stderr = "sandbox refused: " + d.Reason
				return Result{Command: cmd, Refused: d.Reason}, nil
			}
		}
	}
	if !r.allowExec {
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

	workdir := sessionWorkdir(r.dataDir, req.TaskID)
	s, err := r.mgr.getOrCreate(req.TaskID, workdir, scrubbedEnv(workdir))
	if err != nil {
		cmd.Stderr = "could not start session shell: " + err.Error()
		cmd.ExitCode = 127
		return Result{Command: cmd}, nil
	}

	start := time.Now()
	out, errOut, code, timedOut := s.exec(ctx, req.Argv, r.extraEnv, timeout)
	cmd.Duration = time.Since(start)
	cmd.Stdout = clipCap(out)
	cmd.Stderr = clipCap(errOut)
	cmd.Truncated = len(out) > captureCap || len(errOut) > captureCap
	cmd.ExitCode = code
	if timedOut {
		if cmd.Stderr != "" {
			cmd.Stderr += "\n"
		}
		cmd.Stderr += fmt.Sprintf("interrupted after %s (session kept alive; background jobs continue)", timeout)
	}
	return Result{Command: cmd}, nil
}

// sessionWorkdir mirrors LocalRunner.workdir without needing an instance.
func sessionWorkdir(dataDir, taskID string) string {
	var dir string
	if dataDir != "" && taskID != "" {
		dir = filepath.Join(dataDir, "tasks", taskID, "work")
	} else {
		d, err := os.MkdirTemp("", "huitz-sess-")
		if err != nil {
			return os.TempDir()
		}
		dir = d
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return os.TempDir()
	}
	ensureToolHome(dir)
	return dir
}

func clipCap(b []byte) string {
	if len(b) > captureCap {
		return string(b[:captureCap])
	}
	return string(b)
}

// session is one persistent bash process and its I/O.
type session struct {
	mu      sync.Mutex
	cmd     *exec.Cmd
	stdin   interface{ Write([]byte) (int, error) }
	workdir string
	outFile string
	errFile string
	// sentinelCh carries each sentinel line (nonce + exit code) the reader sees.
	reader     *sentinelReader
	hasTimeout bool // coreutils `timeout` is available to bound foreground tools
	dead       bool
}

func newSession(workdir string, env []string) (*session, error) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		return nil, fmt.Errorf("bash not found: %w", err)
	}
	// -s reads commands from stdin; no profile/rc so the environment is the one
	// we pass, not the operator's dotfiles.
	c := exec.Command(bash, "--noprofile", "--norc", "-s")
	c.Dir = workdir
	c.Env = env
	stdin, err := c.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := c.StdoutPipe()
	if err != nil {
		return nil, err
	}
	// The shell's own stderr (not command stderr, which we redirect to a file)
	// is discarded; prompts and job-control notices are noise here.
	c.Stderr = nil
	applySessionIsolation(c) // platform-specific: own process group
	if err := c.Start(); err != nil {
		return nil, err
	}
	_, timeoutErr := exec.LookPath("timeout")
	s := &session{
		cmd:        c,
		stdin:      stdin,
		workdir:    workdir,
		outFile:    filepath.Join(workdir, ".huitz_out"),
		errFile:    filepath.Join(workdir, ".huitz_err"),
		reader:     newSentinelReader(stdout),
		hasTimeout: timeoutErr == nil,
	}
	return s, nil
}

func (s *session) alive() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.dead
}

// exec sends one vetted argv to the shell and waits for its sentinel, returning
// captured stdout, stderr, the exit code, and whether it timed out.
func (s *session) exec(ctx context.Context, argv []string, extraEnv []string, timeout time.Duration) (stdout, stderr []byte, code int, timedOut bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead {
		return nil, []byte("session is not alive"), 127, false
	}

	nonce := newNonce()

	// Background opt-in: a trailing "&" token means "run this detached and keep
	// it running for later commands" (e.g. a listener). We append a bare & and
	// drop the token from the quoted command.
	background := false
	if n := len(argv); n > 0 && argv[n-1] == "&" {
		background = true
		argv = argv[:n-1]
	}

	var script strings.Builder
	// Refresh the per-run environment (e.g. the egress proxy) on every command,
	// so a session that outlives an approval pause still uses the current proxy.
	for _, kv := range extraEnv {
		fmt.Fprintf(&script, "export %s\n", shellQuote(kv))
	}
	cmdline := quoteArgv(argv)
	// Bound foreground EXTERNAL commands with coreutils `timeout` so a hung tool
	// returns control to the shell without a PTY. State-affecting builtins (cd,
	// export, ...) are run directly so the session actually keeps state.
	wrap := ""
	if s.hasTimeout && !background && !isStateBuiltin(argv[0]) {
		secs := int(timeout.Seconds())
		if secs < 1 {
			secs = 1
		}
		wrap = fmt.Sprintf("timeout -k 5 %d ", secs)
	}
	if background {
		fmt.Fprintf(&script, "{ %s ; } >%s 2>%s &\n", cmdline, shellQuote(s.outFile), shellQuote(s.errFile))
		// A backgrounded command's "exit code" is the launch status (0).
		fmt.Fprintf(&script, "printf '%s %%d\\n' 0\n", nonce)
	} else {
		fmt.Fprintf(&script, "{ %s%s ; } >%s 2>%s\n", wrap, cmdline, shellQuote(s.outFile), shellQuote(s.errFile))
		fmt.Fprintf(&script, "printf '%s %%d\\n' \"$?\"\n", nonce)
	}

	// Truncate the capture files so we only read this command's output.
	_ = os.WriteFile(s.outFile, nil, 0o600)
	_ = os.WriteFile(s.errFile, nil, 0o600)

	if _, err := s.stdin.Write([]byte(script.String())); err != nil {
		s.markDead()
		return nil, []byte("session write failed: " + err.Error()), 127, false
	}

	// Safety net: give the in-shell `timeout` a grace margin to fire and emit the
	// sentinel. If even that is exceeded the shell is wedged, so retire it.
	grace := timeout + 8*time.Second
	deadline := time.NewTimer(grace)
	defer deadline.Stop()
	select {
	case res := <-s.reader.wait(nonce):
		code = res
		if code == 124 {
			timedOut = true // coreutils timeout convention
		}
	case <-deadline.C:
		timedOut = true
		code = 124
		s.markDead() // cannot recover a wedged pipe-driven shell; next call makes a fresh one
	case <-ctx.Done():
		timedOut = true
		code = 124
		s.markDead()
	}

	stdout, _ = os.ReadFile(s.outFile)
	stderr, _ = os.ReadFile(s.errFile)
	return stdout, stderr, code, timedOut
}

// stateBuiltins are shell builtins that must run in the shell itself (not under
// a timeout subprocess) because their whole purpose is to change session state.
var stateBuiltins = map[string]bool{
	"cd": true, "export": true, "unset": true, "set": true, "source": true,
	".": true, "alias": true, "unalias": true, "pushd": true, "popd": true,
	"umask": true, "ulimit": true, "shopt": true, "eval": true, "exec": true,
	// Job-control / reporting builtins: they only make sense inside the shell,
	// so never wrap them in a `timeout` subprocess.
	"jobs": true, "wait": true, "bg": true, "fg": true, "disown": true,
	"declare": true, "typeset": true, "local": true, "let": true, "read": true,
	"trap": true, "history": true,
}

func isStateBuiltin(arg0 string) bool { return stateBuiltins[arg0] }

func (s *session) markDead() { s.dead = true }

func (s *session) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dead {
		return
	}
	s.dead = true
	if s.cmd != nil && s.cmd.Process != nil {
		killSessionGroup(s.cmd) // platform-specific: kill the whole process group
	}
	_ = os.Remove(s.outFile)
	_ = os.Remove(s.errFile)
}

// quoteArgv shell-quotes each token and joins them, so the executed command is
// exactly argv with no interpretation of token contents.
func quoteArgv(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		parts[i] = shellQuote(a)
	}
	return strings.Join(parts, " ")
}

// shellQuote single-quotes a string for POSIX shells.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
