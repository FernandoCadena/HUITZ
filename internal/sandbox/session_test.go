package sandbox

import (
	"context"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

func needBash(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
}

func newRunner(t *testing.T) (Runner, *SessionManager, string) {
	t.Helper()
	needBash(t)
	mgr := NewSessionManager()
	t.Cleanup(mgr.CloseAll)
	dir := t.TempDir()
	r := mgr.Runner(true, nil, dir, "", nil)
	return r, mgr, "task-1"
}

func run(t *testing.T, r Runner, taskID string, argv ...string) Result {
	t.Helper()
	res, err := r.Run(context.Background(), Request{TaskID: taskID, Argv: argv, Timeout: 10 * time.Second})
	if err != nil {
		t.Fatalf("run %v: %v", argv, err)
	}
	return res
}

// State must carry across commands in the same task session: a variable
// exported in one command is visible in the next, and cd persists.
func TestSessionStatePersists(t *testing.T) {
	r, _, task := newRunner(t)

	if res := run(t, r, task, "export", "HUITZ_TEST=abc123"); res.Command.ExitCode != 0 {
		t.Fatalf("export exit=%d stderr=%q", res.Command.ExitCode, res.Command.Stderr)
	}
	res := run(t, r, task, "printenv", "HUITZ_TEST")
	if res.Command.ExitCode != 0 || strings.TrimSpace(res.Command.Stdout) != "abc123" {
		t.Fatalf("env did not persist: exit=%d out=%q", res.Command.ExitCode, res.Command.Stdout)
	}

	// cd into a subdir, then confirm pwd persisted.
	run(t, r, task, "mkdir", "-p", "sub/dir")
	if res := run(t, r, task, "cd", "sub/dir"); res.Command.ExitCode != 0 {
		t.Fatalf("cd exit=%d", res.Command.ExitCode)
	}
	res = run(t, r, task, "pwd")
	if !strings.HasSuffix(strings.TrimSpace(res.Command.Stdout), "sub/dir") {
		t.Fatalf("cwd did not persist: %q", res.Command.Stdout)
	}
}

// Separate tasks get separate sessions (no state bleed).
func TestSessionIsolationPerTask(t *testing.T) {
	r, _, _ := newRunner(t)
	run(t, r, "A", "export", "X=fromA")
	res := run(t, r, "B", "bash", "-c", "echo ${X:-unset}")
	if strings.TrimSpace(res.Command.Stdout) != "unset" {
		t.Fatalf("state bled across tasks: %q", res.Command.Stdout)
	}
}

// stdout and stderr are captured separately, and exit codes propagate.
func TestSessionStreamsAndExit(t *testing.T) {
	r, _, task := newRunner(t)
	res := run(t, r, task, "bash", "-c", "echo out; echo err 1>&2; exit 7")
	if res.Command.ExitCode != 7 {
		t.Fatalf("exit = %d, want 7", res.Command.ExitCode)
	}
	if strings.TrimSpace(res.Command.Stdout) != "out" {
		t.Fatalf("stdout = %q", res.Command.Stdout)
	}
	if strings.TrimSpace(res.Command.Stderr) != "err" {
		t.Fatalf("stderr = %q", res.Command.Stderr)
	}
}

// A token containing shell metacharacters must be passed literally, never
// interpreted — no injection from argv contents.
func TestSessionArgvNoInjection(t *testing.T) {
	r, _, task := newRunner(t)
	payload := "; touch PWNED; echo "
	res := run(t, r, task, "echo", payload)
	if strings.TrimSpace(res.Command.Stdout) != strings.TrimSpace(payload) {
		t.Fatalf("argv not passed literally: %q", res.Command.Stdout)
	}
	// The injected `touch PWNED` must not have run.
	chk := run(t, r, task, "bash", "-c", "test -e PWNED && echo yes || echo no")
	if strings.TrimSpace(chk.Command.Stdout) != "no" {
		t.Fatal("argv injection executed a side command")
	}
}

// A backgrounded job (trailing "&") keeps running and a later command sees it.
func TestSessionBackgroundJob(t *testing.T) {
	r, _, task := newRunner(t)
	// Start a background sleep; it returns immediately with exit 0.
	res := run(t, r, task, "sleep", "30", "&")
	if res.Command.ExitCode != 0 {
		t.Fatalf("backgrounded launch exit = %d", res.Command.ExitCode)
	}
	// jobs should list one running job.
	j := run(t, r, task, "jobs")
	if !strings.Contains(j.Command.Stdout, "Running") && !strings.Contains(j.Command.Stdout, "sleep") {
		t.Fatalf("background job not present: %q", j.Command.Stdout)
	}
}

// Execution disabled is refused with no shell spawned.
func TestSessionExecDisabled(t *testing.T) {
	needBash(t)
	mgr := NewSessionManager()
	defer mgr.CloseAll()
	r := mgr.Runner(false, nil, t.TempDir(), "", nil)
	res, _ := r.Run(context.Background(), Request{TaskID: "t", Argv: []string{"id"}})
	if res.Refused == "" || res.Command.ExitCode != -1 {
		t.Fatalf("expected refusal, got exit=%d refused=%q", res.Command.ExitCode, res.Refused)
	}
}

// A command that exceeds the timeout is interrupted but the session survives.
func TestSessionTimeoutKeepsSession(t *testing.T) {
	needBash(t)
	mgr := NewSessionManager()
	defer mgr.CloseAll()
	r := mgr.Runner(true, nil, t.TempDir(), "", nil)
	res, _ := r.Run(context.Background(), Request{TaskID: "t", Argv: []string{"sleep", "10"}, Timeout: 500 * time.Millisecond})
	if !strings.Contains(res.Command.Stderr, "interrupted") {
		t.Fatalf("expected interruption note, got %q", res.Command.Stderr)
	}
	// Session still usable afterwards.
	res2 := run(t, r, "t", "echo", "alive")
	if strings.TrimSpace(res2.Command.Stdout) != "alive" {
		t.Fatalf("session not usable after timeout: %q", res2.Command.Stdout)
	}
}

// A LocalRunner with OnOutput tees live output to the sink while still capturing
// the full command result.
func TestLocalRunnerStreaming(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	r := &LocalRunner{AllowExec: true, DataDir: t.TempDir()}
	var got []byte
	var mu sync.Mutex
	res, err := r.Run(context.Background(), Request{
		TaskID: "t", Argv: []string{"sh", "-c", "printf 'hello '; printf 'world'"},
		OnOutput: func(stream string, chunk []byte) {
			mu.Lock()
			got = append(got, chunk...)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Command.ExitCode != 0 {
		t.Fatalf("exit=%d stderr=%q", res.Command.ExitCode, res.Command.Stderr)
	}
	mu.Lock()
	streamed := string(got)
	mu.Unlock()
	if streamed != "hello world" {
		t.Fatalf("streamed = %q, want 'hello world'", streamed)
	}
	// The full output is still captured in the record.
	if res.Command.Stdout != "hello world" {
		t.Fatalf("recorded stdout = %q", res.Command.Stdout)
	}
}
