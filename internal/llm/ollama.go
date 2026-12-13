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

const ollamaDefaultBase = "http://127.0.0.1:11434"

// ollamaClient speaks Ollama's /api/chat, including its tool-calling support.
type ollamaClient struct {
	base      string
	model     string
	maxTokens int
	hc        *http.Client
}

func newOllama(p config.LLMProfile, hc *http.Client) (Provider, error) {
	base := p.BaseURL
	if base == "" {
		base = ollamaDefaultBase
	}
	return &ollamaClient{
		base:      strings.TrimRight(base, "/"),
		model:     p.Model,
		maxTokens: defaultMaxTokens(p),
		hc:        hc,
	}, nil
}

func (c *ollamaClient) Name() string  { return "ollama" }
func (c *ollamaClient) Model() string { return c.model }

func (c *ollamaClient) Chat(ctx context.Context, req Request) (Response, error) {
	body := map[string]any{
		"model":    c.model,
		"messages": ollamaMessages(req.System, req.Messages),
		"stream":   false,
		"options":  map[string]any{"num_predict": orDefault(req.MaxTokens, c.maxTokens)},
	}
	if req.Temperature > 0 {
		body["options"].(map[string]any)["temperature"] = req.Temperature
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
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/api/chat", bytes.NewReader(buf))
	if err != nil {
		return Response{}, err
	}
	httpReq.Header.Set("content-type", "application/json")

	resp, err := c.hc.Do(httpReq)
	if err != nil {
		return Response{}, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode/100 != 2 {
		return Response{}, fmt.Errorf("ollama: http %d: %s", resp.StatusCode, truncate(string(raw), 500))
	}

	var out struct {
		Message struct {
			Content   string `json:"content"`
			ToolCalls []struct {
				Function struct {
					Name      string          `json:"name"`
					Arguments json.RawMessage `json:"arguments"`
				} `json:"function"`
			} `json:"tool_calls"`
		} `json:"message"`
		DoneReason      string `json:"done_reason"`
		PromptEvalCount int    `json:"prompt_eval_count"`
		EvalCount       int    `json:"eval_count"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return Response{}, fmt.Errorf("ollama: decode: %w", err)
	}
	var r Response
	r.Text = out.Message.Content
	for i, tc := range out.Message.ToolCalls {
		r.ToolCalls = append(r.ToolCalls, ToolCall{
			ID:    fmt.Sprintf("call_%d", i),
			Name:  tc.Function.Name,
			Input: rawOrEmptyObject(tc.Function.Arguments),
		})
	}
	if len(r.ToolCalls) > 0 {
		r.StopReason = "tool_use"
	} else {
		r.StopReason = normalizeStop(out.DoneReason)
	}
	r.Usage = Usage{InputTokens: out.PromptEvalCount, OutputTokens: out.EvalCount}
	return r, nil
}

func ollamaMessages(system string, msgs []Message) []map[string]any {
	var out []map[string]any
	if system != "" {
		out = append(out, map[string]any{"role": "system", "content": system})
	}
	for _, m := range msgs {
		switch m.Role {
		case RoleUser:
			out = append(out, map[string]any{"role": "user", "content": m.Content})
		case RoleTool:
			out = append(out, map[string]any{"role": "tool", "content": m.Content})
		case RoleAssistant:
			msg := map[string]any{"role": "assistant", "content": m.Content}
			if len(m.ToolCalls) > 0 {
				var tcs []map[string]any
				for _, tc := range m.ToolCalls {
					tcs = append(tcs, map[string]any{
						"function": map[string]any{
							"name":      tc.Name,
							"arguments": rawOrEmptyObject(tc.Input),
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
