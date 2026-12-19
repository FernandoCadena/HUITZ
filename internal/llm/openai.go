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

const openaiDefaultBase = "https://api.openai.com"

// openaiClient speaks the OpenAI Chat Completions API, which many gateways and
// local servers emulate; set BaseURL to point at one.
type openaiClient struct {
	base      string
	key       string
	model     string
	maxTokens int
	hc        *http.Client
}

func newOpenAI(p config.LLMProfile, hc *http.Client) (Provider, error) {
	base := p.BaseURL
	if base == "" {
		base = openaiDefaultBase
	}
	// A key is required for api.openai.com but may be empty for a local
	// gateway; we do not hard-fail here.
	return &openaiClient{
		base:      normalizeOpenAIBase(base),
		key:       p.APIKey,
		model:     p.Model,
		maxTokens: defaultMaxTokens(p),
		hc:        hc,
	}, nil
}

// normalizeOpenAIBase trims a trailing slash and a trailing "/v1" so operators
// can paste either "http://host:1234" or the "http://host:1234/v1" that LM
// Studio / Ollama / llama.cpp show in their UI — the request path already adds
// "/v1/chat/completions", so an un-trimmed "/v1" would double it to a 404.
func normalizeOpenAIBase(base string) string {
	b := strings.TrimRight(strings.TrimSpace(base), "/")
	if strings.HasSuffix(b, "/v1") {
		b = strings.TrimSuffix(b, "/v1")
	}
	return strings.TrimRight(b, "/")
}

func (c *openaiClient) Name() string  { return "openai" }
func (c *openaiClient) Model() string { return c.model }

func (c *openaiClient) Chat(ctx context.Context, req Request) (Response, error) {
	body := map[string]any{
		"model":      c.model,
		"max_tokens": orDefault(req.MaxTokens, c.maxTokens),
		"messages":   openaiMessages(req.System, req.Messages),
	}
	if req.Temperature > 0 {
		body["temperature"] = req.Temperature
	}
	if len(req.Tools) > 0 {
		var tools []map[string]any
		for _, t := range req.Tools {
			tools = append(tools, map[string]any{
				"type": "function",
				"function": map[string]any{
					"name":        t.Name,
					"description": t.Description,
					"parameters":  rawOrEmptyObject(t.Schema),
				},
			})
		}
		body["tools"] = tools
	}

	buf, _ := json.Marshal(body)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/v1/chat/completions", bytes.NewReader(buf))
	if err != nil {
		return Response{}, err
	}
	httpReq.Header.Set("content-type", "application/json")
	if c.key != "" {
		httpReq.Header.Set("authorization", "Bearer "+c.key)
	}

	resp, err := c.hc.Do(httpReq)
	if err != nil {
		return Response{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode/100 != 2 {
		return Response{}, fmt.Errorf("openai: http %d: %s", resp.StatusCode, truncate(string(raw), 500))
	}

	var out struct {
		Choices []struct {
			Message struct {
				Content   string `json:"content"`
				ToolCalls []struct {
					ID       string `json:"id"`
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage struct {
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return Response{}, fmt.Errorf("openai: decode: %w", err)
	}
	var r Response
	if len(out.Choices) > 0 {
		ch := out.Choices[0]
		r.Text = ch.Message.Content
		for _, tc := range ch.Message.ToolCalls {
			r.ToolCalls = append(r.ToolCalls, ToolCall{
				ID:    tc.ID,
				Name:  tc.Function.Name,
				Input: json.RawMessage(nonEmptyJSON(tc.Function.Arguments)),
			})
		}
		r.StopReason = normalizeStop(ch.FinishReason)
	}
	r.Usage = Usage{InputTokens: out.Usage.PromptTokens, OutputTokens: out.Usage.CompletionTokens}
	return r, nil
}

func openaiMessages(system string, msgs []Message) []map[string]any {
	var out []map[string]any
	if system != "" {
		out = append(out, map[string]any{"role": "system", "content": system})
	}
	for _, m := range msgs {
		switch m.Role {
		case RoleUser:
			out = append(out, map[string]any{"role": "user", "content": m.Content})
		case RoleTool:
			out = append(out, map[string]any{"role": "tool", "tool_call_id": m.ToolCallID, "content": m.Content})
		case RoleAssistant:
			msg := map[string]any{"role": "assistant"}
			if m.Content != "" {
				msg["content"] = m.Content
			}
			if len(m.ToolCalls) > 0 {
				var tcs []map[string]any
				for _, tc := range m.ToolCalls {
					tcs = append(tcs, map[string]any{
						"id":   tc.ID,
						"type": "function",
						"function": map[string]any{
							"name":      tc.Name,
							"arguments": string(nonEmptyJSON(string(tc.Input))),
						},
					})
				}
				msg["tool_calls"] = tcs
			}
			out = append(out, msg)
		}
	}
	return out
}

func nonEmptyJSON(s string) string {
	if strings.TrimSpace(s) == "" {
		return "{}"
	}
	return s
}
