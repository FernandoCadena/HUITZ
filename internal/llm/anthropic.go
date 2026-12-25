package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/fernandocadena/huitz/internal/config"
)

const anthropicDefaultBase = "https://api.anthropic.com"
const anthropicVersion = "2023-06-01"

type anthropicClient struct {
	base      string
	key       string
	model     string
	maxTokens int
	hc        *http.Client
}

func newAnthropic(p config.LLMProfile, hc *http.Client) (Provider, error) {
	if strings.TrimSpace(p.APIKey) == "" {
		return nil, errNoKey
	}
	base := strings.TrimSpace(p.BaseURL)
	if base == "" {
		base = anthropicDefaultBase
	}
	// The client always appends "/v1/messages". Operators often paste the full
	// API URL ("https://api.anthropic.com/v1" or ".../v1/"), which would produce
	// "/v1/v1/messages" → 404. Normalize: drop trailing slashes and a trailing
	// "/v1" so both the host and the full-URL form work.
	base = strings.TrimRight(base, "/")
	base = strings.TrimSuffix(base, "/v1")
	base = strings.TrimRight(base, "/")
	return &anthropicClient{
		base:      base,
		key:       p.APIKey,
		model:     p.Model,
		maxTokens: defaultMaxTokens(p),
		hc:        hc,
	}, nil
}

func (c *anthropicClient) Name() string  { return "anthropic" }
func (c *anthropicClient) Model() string { return c.model }

func (c *anthropicClient) Chat(ctx context.Context, req Request) (Response, error) {
	msgs := anthropicMessages(req.Messages)
	if len(msgs) == 0 {
		// Anthropic rejects an empty/null messages array; open with a minimal
		// user turn so a caller that forgot to seed one still works.
		msgs = []map[string]any{{"role": "user", "content": []map[string]any{{"type": "text", "text": "Begin."}}}}
	}
	body := map[string]any{
		"model":      c.model,
		"max_tokens": orDefault(req.MaxTokens, c.maxTokens),
		"messages":   msgs,
	}
	if req.System != "" {
		body["system"] = req.System
	}
	if req.Temperature > 0 {
		body["temperature"] = req.Temperature
	}
	if len(req.Tools) > 0 {
		var tools []map[string]any
		for _, t := range req.Tools {
			tools = append(tools, map[string]any{
				"name":         t.Name,
				"description":  t.Description,
				"input_schema": rawOrEmptyObject(t.Schema),
			})
		}
		body["tools"] = tools
	}

	buf, _ := json.Marshal(body)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/v1/messages", bytes.NewReader(buf))
	if err != nil {
		return Response{}, err
	}
	httpReq.Header.Set("content-type", "application/json")
	httpReq.Header.Set("x-api-key", c.key)
	httpReq.Header.Set("anthropic-version", anthropicVersion)

	resp, err := c.hc.Do(httpReq)
	if err != nil {
		return Response{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode/100 != 2 {
		return Response{}, fmt.Errorf("anthropic: http %d: %s", resp.StatusCode, truncate(string(raw), 500))
	}

	var out struct {
		Content []struct {
			Type  string          `json:"type"`
			Text  string          `json:"text"`
			ID    string          `json:"id"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"content"`
		StopReason string `json:"stop_reason"`
		Usage      struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return Response{}, fmt.Errorf("anthropic: decode: %w", err)
	}
	var r Response
	var sb strings.Builder
	for _, b := range out.Content {
		switch b.Type {
		case "text":
			sb.WriteString(b.Text)
		case "tool_use":
			r.ToolCalls = append(r.ToolCalls, ToolCall{ID: b.ID, Name: b.Name, Input: b.Input})
		}
	}
	r.Text = sb.String()
	r.Usage = Usage{InputTokens: out.Usage.InputTokens, OutputTokens: out.Usage.OutputTokens}
	r.StopReason = normalizeStop(out.StopReason)
	return r, nil
}

// anthropicMessages converts flat messages to Anthropic's block format,
// grouping a run of tool-result messages into one user turn.
func anthropicMessages(msgs []Message) []map[string]any {
	out := []map[string]any{} // never nil: a nil slice JSON-encodes to null
	var pendingToolResults []map[string]any
	flush := func() {
		if len(pendingToolResults) > 0 {
			out = append(out, map[string]any{"role": "user", "content": pendingToolResults})
			pendingToolResults = nil
		}
	}
	for _, m := range msgs {
		switch m.Role {
		case RoleTool:
			pendingToolResults = append(pendingToolResults, map[string]any{
				"type":        "tool_result",
				"tool_use_id": m.ToolCallID,
				"content":     m.Content,
			})
		case RoleUser:
			flush()
			out = append(out, map[string]any{
				"role":    "user",
				"content": []map[string]any{{"type": "text", "text": m.Content}},
			})
		case RoleAssistant:
			flush()
			var content []map[string]any
			if m.Content != "" {
				content = append(content, map[string]any{"type": "text", "text": m.Content})
			}
			for _, tc := range m.ToolCalls {
				content = append(content, map[string]any{
					"type":  "tool_use",
					"id":    tc.ID,
					"name":  tc.Name,
					"input": rawOrEmptyObject(tc.Input),
				})
			}
			out = append(out, map[string]any{"role": "assistant", "content": content})
		}
	}
	flush()
	return out
}

func normalizeStop(s string) string {
	switch s {
	case "end_turn", "stop", "stop_sequence":
		return "end"
	case "tool_use", "tool_calls":
		return "tool_use"
	case "max_tokens", "length":
		return "max_tokens"
	default:
		return s
	}
}

func orDefault(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

func rawOrEmptyObject(r json.RawMessage) json.RawMessage {
	if len(r) == 0 {
		return json.RawMessage(`{}`)
	}
	return r
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
