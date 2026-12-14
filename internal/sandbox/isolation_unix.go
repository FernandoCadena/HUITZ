//go:build unix

package sandbox

import (
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
)

// applyIsolation puts the tool in its own process group (so a timeout can kill
// the whole tree) and, when HUITZ runs as root and RunUser is set, drops the
// tool to that unprivileged user before exec.
func (r *LocalRunner) applyIsolation(ec *exec.Cmd) {
	attr := &syscall.SysProcAttr{Setpgid: true}
	if uid, gid, ok := r.dropCreds(); ok {
		attr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}
	}
	ec.SysProcAttr = attr
}

// dropCreds resolves RunUser to uid/gid when HUITZ is root and a user is set.
func (r *LocalRunner) dropCreds() (uid, gid int, ok bool) {
	if r.RunUser == "" || os.Geteuid() != 0 {
		return 0, 0, false
	}
	u, err := user.Lookup(r.RunUser)
	if err != nil {
		return 0, 0, false
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return uid, gid, true
}

// chownForDrop gives the working directory to the unprivileged run user so the
// dropped tool can write to it.
func (r *LocalRunner) chownForDrop(dir string) {
	if uid, gid, ok := r.dropCreds(); ok {
		_ = os.Chown(dir, uid, gid)
	}
}

// applySessionIsolation puts the persistent session shell in its own process
// group so the whole job tree can be signalled/killed together.
func applySessionIsolation(c *exec.Cmd) {
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

// killSessionGroup kills the session shell's entire process group.
func killSessionGroup(c *exec.Cmd) {
	if c.Process == nil {
		return
	}
	// Negative pid = the process group.
	_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
}
