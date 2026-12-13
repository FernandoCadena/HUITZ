// Package llm is HUITZ's model-agnostic LLM layer. The engine drives the
// planner and worker through one Provider interface; concrete clients adapt it
// to Anthropic's Messages API, any OpenAI-compatible endpoint, or a local
// Ollama. The interface is built around tool use (function calling), because
// that is how the worker asks to run tools.
package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/fernandocadena/huitz/internal/config"
)

// Role identifies the author of a message.
type Role string

const (
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
	RoleTool      Role = "tool"
)

// ToolSpec declares a tool the model may call.
type ToolSpec struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Schema is the JSON Schema for the tool's input object.
	Schema json.RawMessage `json:"schema"`
}

// ToolCall is a model's request to invoke a tool.
type ToolCall struct {
	ID    string          `json:"id"`
	Name  string          `json:"name"`
	Input json.RawMessage `json:"input"`
}

// Message is one turn in the conversation. A tool-result message carries
// ToolCallID and puts the result text in Content.
type Message struct {
	Role       Role       `json:"role"`
	Content    string     `json:"content,omitempty"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`   // assistant only
	ToolCallID string     `json:"tool_call_id,omitempty"` // tool-result only
}

// Request is a single completion request.
type Request struct {
	System    string
	Messages  []Message
	Tools     []ToolSpec
	MaxTokens int
	// Temperature is optional (0 uses the provider default).
	Temperature float64
}

// Usage reports token consumption.
type Usage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
}

// Total is prompt+completion tokens.
func (u Usage) Total() int { return u.InputTokens + u.OutputTokens }

// Response is a completion.
type Response struct {
	Text      string
	ToolCalls []ToolCall
	Usage     Usage
	// StopReason is normalized: "end", "tool_use", "max_tokens" or provider raw.
	StopReason string
}

// Provider is an LLM backend.
type Provider interface {
	// Chat performs one completion.
	Chat(ctx context.Context, req Request) (Response, error)
	// Name is the provider identifier (anthropic/openai/ollama).
	Name() string
	// Model is the configured model id.
	Model() string
}

// New builds a Provider from a profile.
func New(p config.LLMProfile) (Provider, error) {
	hc := &http.Client{Timeout: 5 * time.Minute}
	switch strings.ToLower(p.Provider) {
	case "anthropic":
		return newAnthropic(p, hc)
	case "openai":
		return newOpenAI(p, hc)
	case "ollama":
		return newOllama(p, hc)
	default:
		return nil, fmt.Errorf("unknown llm provider %q", p.Provider)
	}
}

// errNoKey is returned when a provider that requires a key has none.
var errNoKey = errors.New("llm: API key is required for this provider")

func defaultMaxTokens(p config.LLMProfile) int {
	if p.MaxTokens > 0 {
		return p.MaxTokens
	}
	return 4096
}
