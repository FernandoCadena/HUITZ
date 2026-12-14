//go:build !unix

package sandbox

import "os/exec"

// applyIsolation is a no-op on non-unix platforms (no process-group or
// privilege-drop support here). HUITZ targets Linux (Kali) for execution.
func (r *LocalRunner) applyIsolation(ec *exec.Cmd) {}

func (r *LocalRunner) chownForDrop(dir string) {}

// applySessionIsolation is a no-op off unix.
func applySessionIsolation(c *exec.Cmd) {}

// killSessionGroup best-effort kills just the process off unix.
func killSessionGroup(c *exec.Cmd) {
	if c.Process != nil {
		_ = c.Process.Kill()
	}
}
