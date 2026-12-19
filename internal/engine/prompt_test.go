package engine

import (
	"strings"
	"testing"
)

func TestWebTargetGuidance(t *testing.T) {
	g := webTargetGuidance()
	for _, want := range []string{
		"scheme://host", "https FIRST", "8443", "curl -skI", "PYTHON",
		"HOST-ONLY", "nuclei -u",
	} {
		if !strings.Contains(g, want) {
			t.Errorf("web target guidance missing %q", want)
		}
	}
}
