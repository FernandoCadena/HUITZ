package notify

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWebhookNotify(t *testing.T) {
	got := make(chan map[string]any, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		got <- m
	}))
	defer srv.Close()

	n := New(Config{WebhookURL: srv.URL})
	if n == nil {
		t.Fatal("notifier should be enabled with a webhook")
	}
	n.Send(Event{Kind: "finding", Severity: "critical", Title: "RCE", Company: "acme", TaskID: "t1"})

	select {
	case m := <-got:
		text, _ := m["text"].(string)
		if text == "" || !contains(text, "CRITICAL") || !contains(text, "RCE") {
			t.Fatalf("unexpected webhook text: %q", text)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("webhook not delivered")
	}
}

func TestDisabledNotifier(t *testing.T) {
	if New(Config{}) != nil {
		t.Fatal("empty config must yield a nil (disabled) notifier")
	}
	var n *Notifier
	n.Send(Event{Kind: "foothold"}) // must not panic on nil
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
