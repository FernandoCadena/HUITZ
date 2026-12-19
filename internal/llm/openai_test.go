package llm

import "testing"

func TestNormalizeOpenAIBase(t *testing.T) {
	cases := map[string]string{
		"http://localhost:1234":       "http://localhost:1234",
		"http://localhost:1234/":      "http://localhost:1234",
		"http://localhost:1234/v1":    "http://localhost:1234",
		"http://localhost:1234/v1/":   "http://localhost:1234",
		" https://api.openai.com/v1 ": "https://api.openai.com",
		"http://host/openai/v1":       "http://host/openai",
	}
	for in, want := range cases {
		if got := normalizeOpenAIBase(in); got != want {
			t.Errorf("normalizeOpenAIBase(%q) = %q, want %q", in, got, want)
		}
	}
}
