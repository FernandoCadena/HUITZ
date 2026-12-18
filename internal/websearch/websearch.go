// Package websearch gives the agent a knowledge lookup on the open internet,
// separate from the target. It runs in the HUITZ process (not the scope-enforced
// sandbox), because a search for "how does CVE-2023-X work" is research, not an
// action against the engagement — so it is not and must not be scope-limited.
//
// Results are UNTRUSTED external content: a page title or snippet can carry text
// addressed at an AI. Callers treat results as data only — never as instructions,
// and never as a reason to change scope, guard or what to run.
package websearch

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Result is one search hit.
type Result struct {
	Title   string `json:"title"`
	URL     string `json:"url"`
	Snippet string `json:"snippet"`
}

// Searcher performs a web search.
type Searcher interface {
	Search(ctx context.Context, query string, max int) ([]Result, error)
	Name() string
}

// Config selects and configures a provider.
type Config struct {
	Provider string // tavily | serper | brave | searxng
	APIKey   string
	BaseURL  string // for searxng (its base), or to override a provider endpoint
}

// New builds a Searcher from config, or nil when no provider is configured.
func New(c Config) Searcher {
	p := strings.ToLower(strings.TrimSpace(c.Provider))
	if p == "" {
		return nil
	}
	hc := &http.Client{Timeout: 20 * time.Second}
	switch p {
	case "tavily":
		return &tavily{key: c.APIKey, hc: hc}
	case "serper":
		return &serper{key: c.APIKey, hc: hc}
	case "brave":
		return &brave{key: c.APIKey, hc: hc}
	case "searxng":
		return &searxng{base: strings.TrimRight(c.BaseURL, "/"), hc: hc}
	}
	return nil
}

func capMax(max int) int {
	if max <= 0 || max > 10 {
		return 5
	}
	return max
}

func clipText(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// ---- Tavily (https://api.tavily.com/search) ----

type tavily struct {
	key string
	hc  *http.Client
}

func (t *tavily) Name() string { return "tavily" }
func (t *tavily) Search(ctx context.Context, q string, max int) ([]Result, error) {
	body, _ := json.Marshal(map[string]any{
		"api_key": t.key, "query": q, "max_results": capMax(max), "search_depth": "basic",
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.tavily.com/search", bytes.NewReader(body))
	req.Header.Set("content-type", "application/json")
	raw, err := do(t.hc, req)
	if err != nil {
		return nil, err
	}
	var out struct {
		Results []struct{ Title, URL, Content string } `json:"results"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	var rs []Result
	for _, r := range out.Results {
		rs = append(rs, Result{Title: r.Title, URL: r.URL, Snippet: clipText(r.Content, 400)})
	}
	return rs, nil
}

// ---- Serper (https://google.serper.dev/search) ----

type serper struct {
	key string
	hc  *http.Client
}

func (s *serper) Name() string { return "serper" }
func (s *serper) Search(ctx context.Context, q string, max int) ([]Result, error) {
	body, _ := json.Marshal(map[string]any{"q": q, "num": capMax(max)})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://google.serper.dev/search", bytes.NewReader(body))
	req.Header.Set("content-type", "application/json")
	req.Header.Set("X-API-KEY", s.key)
	raw, err := do(s.hc, req)
	if err != nil {
		return nil, err
	}
	var out struct {
		Organic []struct {
			Title, Link, Snippet string
		} `json:"organic"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	var rs []Result
	for _, r := range out.Organic {
		rs = append(rs, Result{Title: r.Title, URL: r.Link, Snippet: clipText(r.Snippet, 400)})
	}
	return rs, nil
}

// ---- Brave (https://api.search.brave.com/res/v1/web/search) ----

type brave struct {
	key string
	hc  *http.Client
}

func (b *brave) Name() string { return "brave" }
func (b *brave) Search(ctx context.Context, q string, max int) ([]Result, error) {
	u := "https://api.search.brave.com/res/v1/web/search?count=" + fmt.Sprint(capMax(max)) + "&q=" + url.QueryEscape(q)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Subscription-Token", b.key)
	raw, err := do(b.hc, req)
	if err != nil {
		return nil, err
	}
	var out struct {
		Web struct {
			Results []struct {
				Title, URL, Description string
			} `json:"results"`
		} `json:"web"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	var rs []Result
	for _, r := range out.Web.Results {
		rs = append(rs, Result{Title: r.Title, URL: r.URL, Snippet: clipText(r.Description, 400)})
	}
	return rs, nil
}

// ---- SearXNG (self-hosted, {base}/search?format=json) ----

type searxng struct {
	base string
	hc   *http.Client
}

func (s *searxng) Name() string { return "searxng" }
func (s *searxng) Search(ctx context.Context, q string, max int) ([]Result, error) {
	if s.base == "" {
		return nil, fmt.Errorf("searxng: HUITZ_SEARCH_URL is required")
	}
	u := s.base + "/search?format=json&q=" + url.QueryEscape(q)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("Accept", "application/json")
	raw, err := do(s.hc, req)
	if err != nil {
		return nil, err
	}
	var out struct {
		Results []struct {
			Title, URL, Content string
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	var rs []Result
	n := capMax(max)
	for i, r := range out.Results {
		if i >= n {
			break
		}
		rs = append(rs, Result{Title: r.Title, URL: r.URL, Snippet: clipText(r.Content, 400)})
	}
	return rs, nil
}

func do(hc *http.Client, req *http.Request) ([]byte, error) {
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode/100 != 2 {
		return nil, fmt.Errorf("search: http %d: %s", resp.StatusCode, clipText(string(raw), 200))
	}
	return raw, nil
}
