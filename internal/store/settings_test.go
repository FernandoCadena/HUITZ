package store

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/fernandocadena/huitz/internal/domain"
)

func TestLLMSettingsRoundTrip(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	if _, ok, _ := st.GetLLMSettings(ctx); ok {
		t.Fatal("expected no settings initially")
	}

	in := domain.LLMSettings{Provider: "openai", BaseURL: "https://x", Model: "m", APIKey: "secret", MaxTokens: 2048}
	if err := st.SetLLMSettings(ctx, in); err != nil {
		t.Fatal(err)
	}
	got, ok, err := st.GetLLMSettings(ctx)
	if err != nil || !ok {
		t.Fatalf("get: ok=%v err=%v", ok, err)
	}
	if got.Provider != "openai" || got.Model != "m" || got.APIKey != "secret" || got.MaxTokens != 2048 || got.BaseURL != "https://x" {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
	if got.UpdatedAt.IsZero() {
		t.Fatal("UpdatedAt not set")
	}

	// Overwrite (upsert) and clear.
	if err := st.SetLLMSettings(ctx, domain.LLMSettings{Provider: "ollama", Model: "llama"}); err != nil {
		t.Fatal(err)
	}
	got, _, _ = st.GetLLMSettings(ctx)
	if got.Provider != "ollama" || got.APIKey != "" {
		t.Fatalf("upsert did not replace: %+v", got)
	}
	if err := st.ClearLLMSettings(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := st.GetLLMSettings(ctx); ok {
		t.Fatal("expected cleared")
	}
}
