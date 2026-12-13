//go:build !unix

package sandbox

import "os/exec"

// applyIsolation is a no-op on non-unix platforms (no process-group or
// privilege-drop support here). HUITZ targets Linux (Kali) for execution.
func (r *LocalRunner) applyIsolation(ec *exec.Cmd) {}

func (r *LocalRunner) chownForDrop(dir string) {}
