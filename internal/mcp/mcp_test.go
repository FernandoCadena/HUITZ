package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fernandocadena/huitz/internal/store"
)

func newTestServer(t *testing.T) *Server {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "m.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	_, _ = st.CreateCompany(context.Background(), "acme")
	return &Server{Store: st, Version: "test"}
}

func do(t *testing.T, s *Server, body string) map[string]any {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	w := httptest.NewRecorder()
	s.Handler()(w, r)
	var out map[string]any
	if w.Body.Len() > 0 {
		_ = json.Unmarshal(w.Body.Bytes(), &out)
	}
	return out
}

func TestMCPInitializeAndList(t *testing.T) {
	s := newTestServer(t)
	init := do(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	res, _ := init["result"].(map[string]any)
	if res["protocolVersion"] != protocolVersion {
		t.Fatalf("protocolVersion = %v", res["protocolVersion"])
	}
	list := do(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	tools := list["result"].(map[string]any)["tools"].([]any)
	if len(tools) != len(toolDefs) {
		t.Fatalf("tools = %d, want %d", len(tools), len(toolDefs))
	}
}

func TestMCPToolCall(t *testing.T) {
	s := newTestServer(t)
	resp := do(t, s, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"huitz_list_companies","arguments":{}}}`)
	res := resp["result"].(map[string]any)
	if res["isError"] == true {
		t.Fatal("list_companies returned error")
	}
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if !strings.Contains(text, "acme") {
		t.Fatalf("content missing company: %s", text)
	}
}

func TestMCPUnknownMethod(t *testing.T) {
	s := newTestServer(t)
	resp := do(t, s, `{"jsonrpc":"2.0","id":4,"method":"does/not/exist"}`)
	if resp["error"] == nil {
		t.Fatal("expected error for unknown method")
	}
}

func TestMCPExposesNoExecution(t *testing.T) {
	// Guard against accidentally exposing a run/exec tool over MCP.
	for _, td := range toolDefs {
		name := td["name"].(string)
		for _, bad := range []string{"run", "exec", "tool_", "command", "shell"} {
			if strings.Contains(name, bad) {
				t.Fatalf("MCP must not expose execution-like tool %q", name)
			}
		}
	}
}
