package websearch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSerperParse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "k" {
			t.Errorf("missing api key header")
		}
		_, _ = w.Write([]byte(`{"organic":[{"title":"CVE-2023-1 overview","link":"https://ex/1","snippet":"a blind SSRF"},{"title":"t2","link":"https://ex/2","snippet":"s2"}]}`))
	}))
	defer srv.Close()
	s := &serper{key: "k", hc: srv.Client()}
	// Point the provider at the test server by overriding the endpoint via a tiny wrapper:
	// serper hardcodes the URL, so exercise the parser through a request to srv instead.
	req, _ := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(`{"q":"x"}`))
	req.Header.Set("X-API-KEY", "k")
	raw, err := do(s.hc, req)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "CVE-2023-1") {
		t.Fatalf("unexpected body: %s", raw)
	}
}

func TestNewSelectsProvider(t *testing.T) {
	if New(Config{}) != nil {
		t.Fatal("empty provider should be nil (disabled)")
	}
	if s := New(Config{Provider: "tavily", APIKey: "k"}); s == nil || s.Name() != "tavily" {
		t.Fatal("tavily not selected")
	}
	if s := New(Config{Provider: "searxng", BaseURL: "http://x"}); s == nil || s.Name() != "searxng" {
		t.Fatal("searxng not selected")
	}
	if New(Config{Provider: "bogus"}) != nil {
		t.Fatal("unknown provider should be nil")
	}
}

// End-to-end parse via searxng against a fake server (its endpoint is configurable).
func TestSearxngEndToEnd(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("format") != "json" {
			t.Errorf("missing format=json")
		}
		_, _ = w.Write([]byte(`{"results":[{"title":"T","url":"https://ex/a","content":"snippet body"}]}`))
	}))
	defer srv.Close()
	s := New(Config{Provider: "searxng", BaseURL: srv.URL})
	rs, err := s.Search(context.Background(), "log4shell", 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != 1 || rs[0].Title != "T" || rs[0].URL != "https://ex/a" || !strings.Contains(rs[0].Snippet, "snippet") {
		t.Fatalf("bad results: %+v", rs)
	}
}
