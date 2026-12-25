package engine

import (
	"strings"
	"testing"
)

func TestExplainLLMError(t *testing.T) {
	cases := []struct{ model, in, want string }{
		{"nvidia/x", `openai: http 404: {"detail":"Function 'abc': Not found for account 'q'"}`, "NVIDIA account"},
		{"claude-opus-4-8", `anthropic: http 404: {"type":"not_found_error"}`, "404"},
		{"nvidia/x", `openai: http 401: {"detail":"Invalid JWT serialization: Missing dot delimiter(s)"}`, "Authentication failed"},
		{"m", `openai: http 429: rate limit exceeded`, "Rate-limited"},
		{"m", `boom something generic`, ""},
	}
	for _, c := range cases {
		got := explainLLMError(c.model, c.in)
		if c.want == "" {
			if got != "" {
				t.Fatalf("%q: expected no hint, got %q", c.in, got)
			}
			continue
		}
		if !strings.Contains(got, c.want) {
			t.Fatalf("%q: want hint containing %q, got %q", c.in, c.want, got)
		}
	}
}
