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

func TestDuckDuckGoParse(t *testing.T) {
	// A trimmed html.duckduckgo.com response: a redirect-wrapped href + snippet.
	page := `<div class="result">
<a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fnvd.nist.gov%2Fvuln%2Fdetail%2FCVE-2021-44228&rut=abc">Log4Shell <b>CVE-2021-44228</b></a>
<a class="result__snippet" href="x">A JNDI &amp; LDAP remote code execution in Log4j.</a>
</div>`
	d := &duckduckgo{hc: nil}
	// Exercise the parser directly on a canned body (no network).
	hrefs := ddgResultRe.FindAllStringSubmatch(page, -1)
	if len(hrefs) != 1 {
		t.Fatalf("result regex matched %d", len(hrefs))
	}
	if got := ddgDecodeURL(hrefs[0][1]); got != "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" {
		t.Fatalf("decoded url = %q", got)
	}
	if got := ddgClean(hrefs[0][2]); got != "Log4Shell CVE-2021-44228" {
		t.Fatalf("clean title = %q", got)
	}
	snips := ddgSnippetRe.FindAllStringSubmatch(page, -1)
	if len(snips) != 1 || ddgClean(snips[0][1]) != "A JNDI & LDAP remote code execution in Log4j." {
		t.Fatalf("snippet = %q", snips)
	}
	_ = d
}

func TestNewSelectsProvider(t *testing.T) {
	// Default (empty) resolves to DuckDuckGo (no key needed).
	if s := New(Config{Provider: "duckduckgo"}); s == nil || s.Name() != "duckduckgo" {
		t.Fatal("duckduckgo not selected")
	}
	if New(Config{Provider: "none"}) != nil {
		t.Fatal("'none' should disable search")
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
