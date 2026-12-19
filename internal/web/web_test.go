package web

import (
	"testing"

	"github.com/fernandocadena/huitz/internal/config"
)

func TestHumanNum(t *testing.T) {
	cases := map[int]string{0: "0", 42: "42", 999: "999", 1000: "1.0k", 12345: "12.3k", 2_500_000: "2.5M"}
	for in, want := range cases {
		if got := humanNum(in); got != want {
			t.Errorf("humanNum(%d)=%q want %q", in, got, want)
		}
	}
}

// TestTemplatesParse ensures every embedded template still parses after edits
// (new {{if}} blocks, the retry form, the agent-management panel). New() parses
// the templates before touching any dependency, so nil deps are fine here.
func TestTemplatesParse(t *testing.T) {
	if _, err := New(nil, nil, nil, config.Config{}, "test"); err != nil {
		t.Fatalf("templates failed to parse: %v", err)
	}
}
