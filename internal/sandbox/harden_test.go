package sandbox

import (
	"os/exec"
	"strings"
	"testing"
)

func TestScrubbedEnvDropsSecrets(t *testing.T) {
	env := scrubbedEnv("/tmp/work")
	joined := strings.Join(env, "\n")
	// No inherited HUITZ_* / API keys leak; HOME is the workdir.
	for _, forbidden := range []string{"HUITZ_LLM_API_KEY", "HUITZ_API_TOKEN", "ANTHROPIC"} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("scrubbed env leaked %q", forbidden)
		}
	}
	if !strings.Contains(joined, "HOME=/tmp/work") {
		t.Error("HOME should point at the work dir")
	}
}

func TestWrapArgvKeepsRealArgvLast(t *testing.T) {
	r := &LocalRunner{}
	got := r.wrapArgv([]string{"nmap", "-sT", "example.com"}, 60)
	if len(got) < 3 {
		t.Fatalf("unexpected wrap: %v", got)
	}
	tail := got[len(got)-3:]
	if tail[0] != "nmap" || tail[2] != "example.com" {
		t.Fatalf("real argv must be the tail, got %v", got)
	}
	// If prlimit exists on this host, it must be the outer program.
	if _, err := exec.LookPath("prlimit"); err == nil {
		if !strings.Contains(got[0], "prlimit") {
			t.Fatalf("prlimit should wrap when installed, got %v", got)
		}
	}
}

func TestWrapperDisabledByDefault(t *testing.T) {
	r := &LocalRunner{Wrap: "none"}
	if w := r.pickWrapper(); w != nil {
		t.Errorf("wrapper should be nil when disabled, got %v", w)
	}
}
