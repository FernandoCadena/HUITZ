package llm

import (
	"testing"

	"github.com/fernandocadena/huitz/internal/config"
)

func TestAnthropicBaseNormalization(t *testing.T) {
	cases := map[string]string{
		"":                              "https://api.anthropic.com",
		"https://api.anthropic.com":     "https://api.anthropic.com",
		"https://api.anthropic.com/":    "https://api.anthropic.com",
		"https://api.anthropic.com/v1":  "https://api.anthropic.com",
		"https://api.anthropic.com/v1/": "https://api.anthropic.com",
		"https://gw.example.com/proxy":  "https://gw.example.com/proxy",
	}
	for in, want := range cases {
		p, err := newAnthropic(config.LLMProfile{Provider: "anthropic", Model: "m", APIKey: "k", BaseURL: in}, nil)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		got := p.(*anthropicClient).base
		if got != want {
			t.Fatalf("base %q -> %q, want %q", in, got, want)
		}
	}
}
