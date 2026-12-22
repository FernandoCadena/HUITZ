package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/evidence"
	"github.com/fernandocadena/huitz/internal/scope"
	"github.com/fernandocadena/huitz/internal/store"
)

func setup(t *testing.T) (*store.Store, *evidence.Logger, *CA) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	ctx := context.Background()
	c, _ := st.CreateCompany(ctx, "acme")
	if _, err := st.CreateTask(ctx, domain.Task{ID: "task1", CompanyID: c.ID, Goal: "g"}); err != nil {
		t.Fatal(err)
	}
	led, err := evidence.New(st, filepath.Join(dir, "ev"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := LoadOrCreateCA(filepath.Join(dir, "ca"))
	if err != nil {
		t.Fatal(err)
	}
	return st, led, ca
}

// clientThroughProxy builds an HTTP client that uses the proxy and trusts the
// MITM CA for server verification.
func clientThroughProxy(proxyAddr string, caPEM []byte) *http.Client {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	pu, _ := url.Parse("http://" + proxyAddr)
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pu),
			TLSClientConfig: &tls.Config{RootCAs: pool},
		},
	}
}

func TestProxyHTTPSAllowedCapturesEvidence(t *testing.T) {
	st, led, ca := setup(t)

	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Test", "yes")
		io.WriteString(w, "topsecret-body")
	}))
	defer upstream.Close()

	pol, err := scope.Compile([]domain.ScopeRule{{Kind: "domain", Value: "target.test"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := New(Options{Policy: pol, CA: ca, Evidence: led, Store: st, TaskID: "task1", CompanyID: "c"})
	// The upstream test cert is for example.com, not target.test; this leg only
	// exercises the proxy, so skip upstream name verification and redirect the
	// dial to the real test server.
	p.transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	p.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return net.Dial(network, upstream.Listener.Addr().String())
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	client := clientThroughProxy(p.Addr(), ca.CertPEM())
	resp, err := client.Get("https://target.test/secret")
	if err != nil {
		t.Fatalf("request through proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "topsecret-body" {
		t.Fatalf("unexpected body %q", body)
	}

	// Evidence recorded with the real traffic? (logged just after the client
	// receives the response, so poll briefly.)
	recs := waitEvidence(t, st, "task1", 1)
	data, err := led.ReadContent(recs[0])
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	if !strings.Contains(s, "topsecret-body") || !strings.Contains(s, "target.test") {
		t.Fatalf("evidence missing request/response detail:\n%s", s)
	}
	if recs[0].Meta["status"] != "200" {
		t.Fatalf("evidence meta status = %q", recs[0].Meta["status"])
	}
	if a, _ := p.Stats(); a == 0 {
		t.Fatalf("expected allowed count > 0")
	}
}

func TestProxyHTTPSDeniedOutOfScope(t *testing.T) {
	st, led, ca := setup(t)
	pol, _ := scope.Compile([]domain.ScopeRule{{Kind: "domain", Value: "target.test"}}, nil)
	p := New(Options{Policy: pol, CA: ca, Evidence: led, Store: st, TaskID: "task1", CompanyID: "c"})
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	client := clientThroughProxy(p.Addr(), ca.CertPEM())
	_, err := client.Get("https://evil.example/") // not in scope
	if err == nil {
		t.Fatalf("expected out-of-scope request to fail")
	}
	if _, d := p.Stats(); d == 0 {
		t.Fatalf("expected denied count > 0")
	}
}

func TestProxyPlainHTTPAllowed(t *testing.T) {
	st, led, ca := setup(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "plain-ok")
	}))
	defer upstream.Close()

	pol, _ := scope.Compile([]domain.ScopeRule{{Kind: "domain", Value: "plain.test"}}, nil)
	p := New(Options{Policy: pol, CA: ca, Evidence: led, Store: st, TaskID: "task1", CompanyID: "c"})
	p.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return net.Dial(network, upstream.Listener.Addr().String())
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	client := clientThroughProxy(p.Addr(), ca.CertPEM())
	resp, err := client.Get("http://plain.test/x")
	if err != nil {
		t.Fatalf("plain http through proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "plain-ok" {
		t.Fatalf("unexpected body %q", body)
	}
	waitEvidence(t, st, "task1", 1)
}

// TestProxyRewritesUserAgent verifies the OpSec control: a configured UserAgent
// replaces whatever the tool sent, uniformly.
func TestProxyRewritesUserAgent(t *testing.T) {
	st, led, ca := setup(t)
	var gotUA string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUA = r.Header.Get("User-Agent")
		io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	pol, _ := scope.Compile([]domain.ScopeRule{{Kind: "domain", Value: "plain.test"}}, nil)
	p := New(Options{Policy: pol, CA: ca, Evidence: led, Store: st, TaskID: "t", CompanyID: "c",
		UserAgent: "Mozilla/5.0 (generic)"})
	p.transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return net.Dial(network, upstream.Listener.Addr().String())
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	client := clientThroughProxy(p.Addr(), ca.CertPEM())
	req, _ := http.NewRequest("GET", "http://plain.test/x", nil)
	req.Header.Set("User-Agent", "sqlmap/1.8") // tool default that must be overridden
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	resp.Body.Close()
	if gotUA != "Mozilla/5.0 (generic)" {
		t.Fatalf("User-Agent not rewritten: upstream saw %q", gotUA)
	}
}

// waitEvidence polls for at least n ledger records (the proxy logs evidence just
// after returning the response to the client, so it can lag the HTTP call).
func waitEvidence(t *testing.T, st *store.Store, taskID string, n int) []domain.Evidence {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		recs, err := st.ListEvidence(context.Background(), taskID)
		if err == nil && len(recs) >= n {
			return recs
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected >=%d evidence records, got %d (err %v)", n, len(recs), err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
