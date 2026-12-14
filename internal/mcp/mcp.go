// Package mcp exposes a minimal, read-only Model Context Protocol server over
// JSON-RPC 2.0 so MCP clients can query HUITZ: engagements, assets, findings,
// coverage and evidence verification. It deliberately exposes no tool execution
// — running security tools stays behind HUITZ's scope/guard/approval, never
// reachable through MCP.
package mcp

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/fernandocadena/huitz/internal/evidence"
	"github.com/fernandocadena/huitz/internal/store"
)

const protocolVersion = "2024-11-05"

// Server answers MCP JSON-RPC requests from the store (read-only).
type Server struct {
	Store    *store.Store
	Evidence *evidence.Logger
	Version  string
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// Handler returns the HTTP handler for the MCP endpoint. Transport is a single
// POST of a JSON-RPC request (Streamable HTTP's simple form).
func (s *Server) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req rpcRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeRPC(w, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}})
			return
		}
		// Notifications (no id) get no response body.
		if len(req.ID) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		resp := s.dispatch(r.Context(), req)
		resp.JSONRPC = "2.0"
		resp.ID = req.ID
		writeRPC(w, resp)
	}
}

func (s *Server) dispatch(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{Result: map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "huitz", "version": s.Version},
		}}
	case "ping":
		return rpcResponse{Result: map[string]any{}}
	case "tools/list":
		return rpcResponse{Result: map[string]any{"tools": toolDefs}}
	case "tools/call":
		return s.callTool(ctx, req.Params)
	default:
		return rpcResponse{Error: &rpcError{Code: -32601, Message: "method not found: " + req.Method}}
	}
}

// toolDefs are the read-only tools advertised to MCP clients.
var toolDefs = []map[string]any{
	{"name": "huitz_list_companies", "description": "List engagements (companies).",
		"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}},
	{"name": "huitz_list_findings", "description": "List findings for a company.",
		"inputSchema": obj("company_id")},
	{"name": "huitz_list_assets", "description": "List discovered assets for a company.",
		"inputSchema": obj("company_id")},
	{"name": "huitz_list_coverage", "description": "List the exploration coverage frontier for a task.",
		"inputSchema": obj("task_id")},
	{"name": "huitz_verify_evidence", "description": "Verify the tamper-evident evidence ledger for a task and report the result.",
		"inputSchema": obj("task_id")},
}

func obj(required ...string) map[string]any {
	props := map[string]any{}
	for _, r := range required {
		props[r] = map[string]any{"type": "string"}
	}
	return map[string]any{"type": "object", "properties": props, "required": required}
}

func (s *Server) callTool(ctx context.Context, params json.RawMessage) rpcResponse {
	var p struct {
		Name      string `json:"name"`
		Arguments struct {
			CompanyID string `json:"company_id"`
			TaskID    string `json:"task_id"`
		} `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return rpcResponse{Error: &rpcError{Code: -32602, Message: "invalid params"}}
	}
	var payload any
	var err error
	switch p.Name {
	case "huitz_list_companies":
		payload, err = s.Store.ListCompanies(ctx)
	case "huitz_list_findings":
		payload, err = s.Store.ListFindings(ctx, p.Arguments.CompanyID)
	case "huitz_list_assets":
		payload, err = s.Store.ListAssets(ctx, p.Arguments.CompanyID)
	case "huitz_list_coverage":
		payload, err = s.Store.ListCoverage(ctx, p.Arguments.TaskID)
	case "huitz_verify_evidence":
		if s.Evidence == nil {
			return toolResult("evidence ledger not configured", true)
		}
		payload, err = s.Evidence.Verify(ctx, p.Arguments.TaskID)
	default:
		return rpcResponse{Error: &rpcError{Code: -32602, Message: "unknown tool: " + p.Name}}
	}
	if err != nil {
		return toolResult("error: "+err.Error(), true)
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	return toolResult(string(b), false)
}

// toolResult wraps text content in the MCP tools/call result shape.
func toolResult(text string, isErr bool) rpcResponse {
	return rpcResponse{Result: map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isErr,
	}}
}

func writeRPC(w http.ResponseWriter, resp rpcResponse) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}
