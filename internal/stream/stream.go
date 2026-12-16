// Package stream is HUITZ's in-process pub/sub for live task activity. The engine
// publishes events as a task runs — command start/output/end, plus audit events
// (intents, findings, approvals, completion) — and the web layer relays them to
// the browser over Server-Sent Events, so an operator watches output and errors
// in real time instead of waiting for a command to finish.
//
// Publishing never blocks the engine: a slow or absent subscriber simply drops
// events (the recorded task page remains the source of truth).
package stream

import (
	"sync"
	"time"
)

// Event is one piece of live task activity.
type Event struct {
	// Type is "command_start", "output", "command_end", "audit" or "state".
	Type string `json:"type"`
	// CmdID correlates output and command_end to a command_start.
	CmdID string `json:"cmd_id,omitempty"`
	// Argv is the command line (on command_start).
	Argv string `json:"argv,omitempty"`
	// Stream is "stdout" or "stderr" (on output).
	Stream string `json:"stream,omitempty"`
	// Data is an output chunk (on output).
	Data string `json:"data,omitempty"`
	// ExitCode is set on command_end.
	ExitCode *int `json:"exit_code,omitempty"`
	// Kind/Message carry audit and state events.
	Kind    string    `json:"kind,omitempty"`
	Message string    `json:"message,omitempty"`
	At      time.Time `json:"at"`
}

// subChanBuffer bounds a subscriber's queue; past it, events for that subscriber
// are dropped rather than blocking the publisher.
const subChanBuffer = 256

// Hub fans out events per task ID.
type Hub struct {
	mu   sync.Mutex
	next int
	subs map[string]map[int]chan Event
}

// New builds an empty Hub.
func New() *Hub { return &Hub{subs: map[string]map[int]chan Event{}} }

// Subscribe registers a listener for a task's events. It returns a subscription
// id (for Unsubscribe) and a receive-only channel.
func (h *Hub) Subscribe(taskID string) (int, <-chan Event) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.subs[taskID] == nil {
		h.subs[taskID] = map[int]chan Event{}
	}
	id := h.next
	h.next++
	ch := make(chan Event, subChanBuffer)
	h.subs[taskID][id] = ch
	return id, ch
}

// Unsubscribe removes a listener and closes its channel.
func (h *Hub) Unsubscribe(taskID string, id int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if m := h.subs[taskID]; m != nil {
		if ch, ok := m[id]; ok {
			close(ch)
			delete(m, id)
		}
		if len(m) == 0 {
			delete(h.subs, taskID)
		}
	}
}

// Publish delivers an event to every current subscriber of a task. It never
// blocks: a full subscriber queue drops the event.
func (h *Hub) Publish(taskID string, e Event) {
	if h == nil {
		return
	}
	if e.At.IsZero() {
		e.At = time.Now().UTC()
	}
	h.mu.Lock()
	m := h.subs[taskID]
	chans := make([]chan Event, 0, len(m))
	for _, ch := range m {
		chans = append(chans, ch)
	}
	h.mu.Unlock()
	for _, ch := range chans {
		select {
		case ch <- e:
		default: // slow subscriber: drop rather than block the engine
		}
	}
}

// HasSubscribers reports whether anyone is watching a task (lets the engine skip
// per-chunk work when no one is listening).
func (h *Hub) HasSubscribers(taskID string) bool {
	if h == nil {
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs[taskID]) > 0
}
