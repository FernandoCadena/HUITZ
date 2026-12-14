// Package oob implements HUITZ's out-of-band (OOB) interaction webhook: a
// separate, unauthenticated HTTP listener that targets under test can reach.
//
// The flow proves blind / out-of-band vulnerabilities:
//
//  1. The agent, about to plant a blind payload (blind SSRF, blind SQLi/RCE,
//     XXE, a callback in a header, ...), calls Register with the REASON it is
//     testing and gets back a unique callback URL.
//  2. It embeds that URL in the payload and fires it at the in-scope target.
//  3. If the target is vulnerable, it calls back to the URL out of band. The
//     webhook records the inbound request as tamper-evident evidence bound to
//     the task, and correlates it to the token's reason.
//  4. The agent polls Interactions (via the engine tool) and, on a hit, raises
//     a finding citing the interaction — a receipt a human can verify.
//
// Security: this listener only answers correlation-token paths. An unknown or
// malformed token gets a generic 404 with no information. It never serves the
// API, the UI, or anything else, and it reflects no attacker-controlled data in
// its response body, so it cannot be abused as an open redirector or reflector.
package oob

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/evidence"
	"github.com/fernandocadena/huitz/internal/store"
)

// maxBodyCapture bounds how many bytes of an inbound callback body are preserved
// as evidence, so a flood cannot exhaust disk.
const maxBodyCapture = 64 << 10 // 64 KiB

// tokenLen is the number of random bytes in a correlation token (hex-encoded).
const tokenLen = 10

// Server is the OOB interaction webhook.
type Server struct {
	st        *store.Store
	led       *evidence.Logger
	publicURL string // base URL embedded in payloads, no trailing slash
}

// New builds an OOB server. led may be nil (interactions are still recorded in
// the store, but without a tamper-evident ledger entry).
func New(st *store.Store, led *evidence.Logger, publicURL string) *Server {
	return &Server{st: st, led: led, publicURL: strings.TrimRight(publicURL, "/")}
}

// PublicURL returns the configured base URL.
func (s *Server) PublicURL() string { return s.publicURL }

// Register mints a token for a task with the reason it tests, persists it, and
// returns the callback URL for the agent to embed in a payload.
func (s *Server) Register(ctx context.Context, taskID, companyID, reason string) (domain.OOBToken, string, error) {
	tok, err := newToken()
	if err != nil {
		return domain.OOBToken{}, "", err
	}
	t := domain.OOBToken{Token: tok, TaskID: taskID, CompanyID: companyID, Reason: strings.TrimSpace(reason)}
	if t, err = s.st.RegisterOOBToken(ctx, t); err != nil {
		return domain.OOBToken{}, "", err
	}
	return t, s.urlFor(tok), nil
}

// urlFor builds the callback URL for a token. Both the bare path and any
// sub-path/query under it are captured, so payloads can append context.
func (s *Server) urlFor(token string) string {
	base := s.publicURL
	if base == "" {
		base = "http://HUITZ-OOB-HOST"
	}
	return base + "/" + token
}

// Handler returns the catch-all webhook handler. Mount it as the ENTIRE handler
// of a dedicated listener — never alongside the API or UI.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handle)
	return mux
}

// handle records any request whose first path segment is a known token.
func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	// Extract the first path segment as the candidate token.
	p := strings.TrimPrefix(r.URL.Path, "/")
	token := p
	if i := strings.IndexByte(p, '/'); i >= 0 {
		token = p[:i]
	}
	if !validToken(token) {
		http.NotFound(w, r)
		return
	}
	tok, err := s.st.GetOOBToken(r.Context(), token)
	if err != nil {
		// Unknown token: say nothing useful.
		http.NotFound(w, r)
		return
	}

	proto := "http"
	if r.TLS != nil {
		proto = "https"
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, maxBodyCapture))

	interaction := domain.OOBInteraction{
		Token:      token,
		TaskID:     tok.TaskID,
		Reason:     tok.Reason,
		Proto:      proto,
		Method:     r.Method,
		Path:       r.URL.RequestURI(),
		RemoteAddr: clientIP(r),
		UserAgent:  clip(r.UserAgent(), 512),
	}
	if len(body) > 0 {
		sum := sha256.Sum256(body)
		interaction.BodySHA256 = hex.EncodeToString(sum[:])
	}

	// Preserve the raw inbound request as tamper-evident evidence.
	if s.led != nil {
		record := renderRequest(r, body, proto)
		meta := map[string]string{
			"oob_token": token,
			"reason":    tok.Reason,
			"remote":    interaction.RemoteAddr,
			"method":    r.Method,
		}
		if ev, lerr := s.led.Log(r.Context(), tok.TaskID, domain.EvidenceOOB, record, meta); lerr == nil {
			interaction.EvidenceID = ev.ID
		} else {
			slog.Warn("oob: evidence log failed", "err", lerr.Error())
		}
	}

	if _, err := s.st.RecordOOBInteraction(r.Context(), interaction); err != nil {
		slog.Warn("oob: record interaction failed", "err", err.Error())
	}
	slog.Info("oob: interaction recorded", "task", tok.TaskID, "token", token, "remote", interaction.RemoteAddr, "reason", tok.Reason)

	// Minimal, fixed response: enough for a blind client to see a 200, nothing
	// reflected.
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok\n")
}

// renderRequest serializes an inbound request into a stable, human-readable
// blob for the evidence ledger.
func renderRequest(r *http.Request, body []byte, proto string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "# HUITZ OOB interaction\n")
	fmt.Fprintf(&b, "received_at: %s\n", time.Now().UTC().Format(time.RFC3339Nano))
	fmt.Fprintf(&b, "proto: %s\n", proto)
	fmt.Fprintf(&b, "remote: %s\n\n", clientIP(r))
	fmt.Fprintf(&b, "%s %s %s\n", r.Method, r.URL.RequestURI(), r.Proto)
	fmt.Fprintf(&b, "Host: %s\n", r.Host)
	for _, h := range sortedHeaderKeys(r.Header) {
		for _, v := range r.Header[h] {
			fmt.Fprintf(&b, "%s: %s\n", h, v)
		}
	}
	if len(body) > 0 {
		b.WriteString("\n")
		b.Write(body)
	}
	return []byte(b.String())
}

func newToken() (string, error) {
	buf := make([]byte, tokenLen)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// validToken accepts only lowercase hex of the expected length, so the catch-all
// cannot be probed with arbitrary paths.
func validToken(s string) bool {
	if len(s) != tokenLen*2 {
		return false
	}
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func clientIP(r *http.Request) string {
	host := r.RemoteAddr
	if i := strings.LastIndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	return strings.Trim(host, "[]")
}

func clip(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

func sortedHeaderKeys(h http.Header) []string {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	// simple insertion sort to avoid importing sort for a tiny slice
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}
