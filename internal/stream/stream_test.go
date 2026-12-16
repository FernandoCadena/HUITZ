package stream

import (
	"testing"
	"time"
)

func TestPublishSubscribe(t *testing.T) {
	h := New()
	id, ch := h.Subscribe("t1")
	defer h.Unsubscribe("t1", id)

	if !h.HasSubscribers("t1") {
		t.Fatal("expected a subscriber")
	}
	h.Publish("t1", Event{Type: "output", Data: "hello"})
	select {
	case e := <-ch:
		if e.Type != "output" || e.Data != "hello" {
			t.Fatalf("bad event: %+v", e)
		}
		if e.At.IsZero() {
			t.Fatal("At not stamped")
		}
	case <-time.After(time.Second):
		t.Fatal("no event received")
	}
}

func TestPerTaskIsolation(t *testing.T) {
	h := New()
	_, chA := h.Subscribe("A")
	h.Publish("B", Event{Type: "output", Data: "for B"})
	select {
	case e := <-chA:
		t.Fatalf("subscriber A received B's event: %+v", e)
	case <-time.After(100 * time.Millisecond):
	}
}

func TestUnsubscribeCloses(t *testing.T) {
	h := New()
	id, ch := h.Subscribe("t")
	h.Unsubscribe("t", id)
	if _, open := <-ch; open {
		t.Fatal("channel should be closed after unsubscribe")
	}
	if h.HasSubscribers("t") {
		t.Fatal("no subscribers expected")
	}
}

func TestPublishNeverBlocks(t *testing.T) {
	h := New()
	h.Subscribe("t") // never drained
	done := make(chan struct{})
	go func() {
		for i := 0; i < subChanBuffer*4; i++ {
			h.Publish("t", Event{Type: "output", Data: "x"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Publish blocked on a full subscriber queue")
	}
}

func TestNilHubSafe(t *testing.T) {
	var h *Hub
	h.Publish("t", Event{Type: "output"}) // must not panic
	if h.HasSubscribers("t") {
		t.Fatal("nil hub has no subscribers")
	}
}
