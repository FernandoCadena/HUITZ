package web

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fernandocadena/huitz/internal/engine"
	"github.com/fernandocadena/huitz/internal/stream"
)

// getTaskStream relays hub events to the client in SSE wire format.
func TestSSERelaysEvents(t *testing.T) {
	hub := stream.New()
	s := &Server{Engine: &engine.Engine{Stream: hub}}

	req := httptest.NewRequest(http.MethodGet, "/tasks/t1/stream", nil)
	req.SetPathValue("id", "t1")
	ctx, cancel := context.WithCancel(req.Context())
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()

	done := make(chan struct{})
	go func() {
		s.getTaskStream(rec, req)
		close(done)
	}()

	// Give the handler a moment to subscribe, then publish events.
	deadline := time.After(2 * time.Second)
	for !hub.HasSubscribers("t1") {
		select {
		case <-deadline:
			t.Fatal("handler never subscribed")
		case <-time.After(5 * time.Millisecond):
		}
	}
	ec := 0
	hub.Publish("t1", stream.Event{Type: "command_start", Argv: "nmap -sV example.com"})
	hub.Publish("t1", stream.Event{Type: "output", Stream: "stdout", Data: "80/tcp open http"})
	hub.Publish("t1", stream.Event{Type: "command_end", ExitCode: &ec})
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done

	body := rec.Body.String()
	for _, want := range []string{
		": connected",
		"event: command_start",
		"nmap -sV example.com",
		"event: output",
		"80/tcp open http",
		"event: command_end",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("SSE body missing %q\n---\n%s", want, body)
		}
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content-type = %q", ct)
	}
}

// Without a hub the endpoint fails cleanly.
func TestSSENoHub(t *testing.T) {
	s := &Server{Engine: &engine.Engine{}}
	req := httptest.NewRequest(http.MethodGet, "/tasks/t/stream", nil)
	req.SetPathValue("id", "t")
	rec := httptest.NewRecorder()
	s.getTaskStream(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("code = %d, want 503", rec.Code)
	}
}
