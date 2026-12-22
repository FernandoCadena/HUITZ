package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fernandocadena/huitz/internal/config"
)

// TestAnthropicNeverSendsEmptyMessages guards the fix for the "messages: Input
// should be a valid array" 400: an empty request must still carry a non-empty
// messages array.
func TestAnthropicNeverSendsEmptyMessages(t *testing.T) {
	var gotMsgs []any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(b, &body)
		if m, ok := body["messages"].([]any); ok {
			gotMsgs = m
		}
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`))
	}))
	defer srv.Close()

	c, err := newAnthropic(config.LLMProfile{Provider: "anthropic", BaseURL: srv.URL, Model: "claude-x", APIKey: "k"}, srv.Client())
	if err != nil {
		t.Fatalf("newAnthropic: %v", err)
	}
	if _, err := c.Chat(context.Background(), Request{}); err != nil {
		t.Fatalf("Chat with empty request: %v", err)
	}
	if len(gotMsgs) == 0 {
		t.Fatalf("anthropic received empty/null messages array; want >=1 message")
	}
}

// TestAnthropicMessagesNotNil ensures the mapper itself never yields a nil slice
// (which JSON-encodes to null).
func TestAnthropicMessagesNotNil(t *testing.T) {
	if got := anthropicMessages(nil); got == nil {
		t.Fatal("anthropicMessages(nil) = nil; want non-nil empty slice")
	}
}
