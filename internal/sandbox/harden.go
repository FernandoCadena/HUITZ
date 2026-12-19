package sandbox

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// Resource-limit defaults applied via prlimit when available. These bound a
// single tool run so a misbehaving tool cannot exhaust the host.
const (
	rlimitNproc  = 2048
	rlimitFsize  = 2 << 30 // 2 GiB per output file
	rlimitNofile = 8192
	cpuSlackSecs = 30 // CPU-seconds allowed beyond the wall timeout
)

// Note: we deliberately do NOT cap address space (RLIMIT_AS). Go binaries and
// heavy Python tools (e.g. bbot) reserve huge *virtual* memory at startup and
// fail under an --as cap (manifesting as odd errors like "failure writing
// logs"). Bound real memory with systemd MemoryMax instead; RSS, not virtual
// address space, is what matters.

// workdir returns (creating) the per-task working directory the tool runs in.
// When DataDir is empty a temp dir is used. On a privilege drop the directory
// is chowned so the unprivileged user can write to it.
func (r *LocalRunner) workdir(taskID string) string {
	var dir string
	if r.DataDir != "" && taskID != "" {
		dir = filepath.Join(r.DataDir, "tasks", taskID, "work")
	} else {
		d, err := os.MkdirTemp("", "huitz-run-")
		if err != nil {
			return os.TempDir()
		}
		dir = d
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return os.TempDir()
	}
	ensureToolHome(dir)
	r.chownForDrop(dir) // platform-specific; no-op unless dropping privileges
	return dir
}

// ensureToolHome pre-creates the dot-dirs tools expect under HOME (which the
// sandbox points at the workdir), so a tool's first-run config/cache write does
// not fail just because the parent directory is missing.
func ensureToolHome(dir string) {
	for _, sub := range []string{".config", ".cache", ".local/share"} {
		_ = os.MkdirAll(filepath.Join(dir, sub), 0o750)
	}
}

// scrubbedEnv returns a minimal environment, dropping all inherited variables
// (including HUITZ_* and any provider API keys) so a tool never sees HUITZ's
// secrets. HOME/TMPDIR point at the task working directory.
func scrubbedEnv(workdir string) []string {
	return []string{
		"PATH=" + toolPATH(),
		"HOME=" + workdir,
		"TMPDIR=" + workdir,
		"LANG=C.UTF-8",
		"LC_ALL=C.UTF-8",
		"HUITZ_SANDBOX=1",
	}
}

// toolPATH is the PATH the sandbox runs tools with. It inherits the process PATH
// (so tools install wherever the operator put them, and `huitz doctor` — which
// looks up the process PATH — agrees with what actually runs) and adds the
// common Kali/Go/pipx locations where offensive tools land. Only existing
// directories are kept, deduplicated, process PATH first.
func toolPATH() string {
	base := os.Getenv("PATH")
	if base == "" {
		base = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	}
	extra := []string{"/root/go/bin", "/usr/local/go/bin", "/snap/bin", "/opt/metasploit-framework/bin"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		extra = append(extra, home+"/go/bin", home+"/.local/bin")
	}
	seen := map[string]bool{}
	var out []string
	for _, d := range append(strings.Split(base, ":"), extra...) {
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		if fi, err := os.Stat(d); err == nil && fi.IsDir() {
			out = append(out, d)
		}
	}
	return strings.Join(out, ":")
}

// wrapArgv prepends resource-limit and optional isolation wrappers in front of
// the real argv, using only tools that are installed. The real argv is always
// the tail, so the recorded command stays truthful.
func (r *LocalRunner) wrapArgv(argv []string, wallSecs int) []string {
	final := append([]string{}, argv...)

	// Resource limits via prlimit (util-linux; present on Kali). Set HUITZ_RLIMITS=0
	// to run tools without the prlimit wrapper (escape hatch for odd hosts).
	if path, err := exec.LookPath("prlimit"); err == nil && os.Getenv("HUITZ_RLIMITS") != "0" {
		cpu := wallSecs + cpuSlackSecs
		if cpu <= 0 {
			cpu = 60
		}
		pre := []string{path,
			"--cpu=" + strconv.Itoa(cpu),
			"--nproc=" + strconv.Itoa(rlimitNproc),
			"--fsize=" + strconv.Itoa(rlimitFsize),
			"--nofile=" + strconv.Itoa(rlimitNofile),
			"--",
		}
		final = append(pre, final...)
	}

	// Optional filesystem isolation wrapper (outermost).
	if wrap := r.pickWrapper(); wrap != nil {
		final = append(wrap, final...)
	}
	return final
}

// pickWrapper returns the isolation wrapper prefix, or nil when disabled or the
// selected wrapper is not installed. Network stays reachable (tools need it);
// the wrapper restricts the filesystem.
func (r *LocalRunner) pickWrapper() []string {
	choice := r.Wrap
	if choice == "" || choice == "none" {
		return nil
	}
	firejail, haveFJ := lookInstalled("firejail")
	bwrap, haveBW := lookInstalled("bwrap")

	switch choice {
	case "auto":
		if haveFJ {
			return firejailPrefix(firejail)
		}
		if haveBW {
			return bwrapPrefix(bwrap)
		}
		return nil
	case "firejail":
		if haveFJ {
			return firejailPrefix(firejail)
		}
	case "bwrap":
		if haveBW {
			return bwrapPrefix(bwrap)
		}
	}
	return nil
}

func firejailPrefix(path string) []string {
	// Keep network, drop a default profile's surprises, give a private home.
	return []string{path, "--quiet", "--noprofile", "--private"}
}

func bwrapPrefix(path string) []string {
	// Read-only root, writable cwd, own PID namespace, shared network.
	return []string{path,
		"--ro-bind", "/", "/",
		"--dev", "/dev",
		"--proc", "/proc",
		"--tmpfs", "/tmp",
		"--unshare-pid",
		"--share-net",
		"--die-with-parent",
	}
}

func lookInstalled(name string) (string, bool) {
	p, err := exec.LookPath(name)
	return p, err == nil
}
