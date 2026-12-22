// Package proxy is HUITZ's scope-enforcing egress proxy. Sandboxed tools are
// pointed at it via HTTP(S)_PROXY; it admits a connection only when the target
// host is inside the task's authorized scope, and for admitted HTTPS it performs
// a man-in-the-middle (using the install CA) so the full request/response flow
// is recorded into the tamper-evident evidence ledger. This gives two of ARTEX's
// core properties at once: scope enforced at the network layer, and findings that
// can keep the exact traffic that proves them.
//
// Note: this governs HTTP(S) tooling. Tools that open raw sockets (nmap, masscan)
// bypass an HTTP proxy; constraining those needs network-namespace/firewall
// isolation, which is a separate layer.
package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/evidence"
	"github.com/fernandocadena/huitz/internal/scope"
	"github.com/fernandocadena/huitz/internal/store"
)

// hopByHop headers are connection-scoped and must not be forwarded.
var hopByHop = map[string]bool{
	"Connection": true, "Proxy-Connection": true, "Keep-Alive": true,
	"Proxy-Authenticate": true, "Proxy-Authorization": true, "Te": true,
	"Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
}

// Options configure a per-task proxy.
type Options struct {
	Policy    *scope.Policy
	CA        *CA
	Evidence  *evidence.Logger
	Store     *store.Store // for audit; may be nil
	TaskID    string
	CompanyID string
	// BodyCap bounds how many bytes of each request/response body are captured
	// as evidence (the full body is still forwarded). 0 => 64 KiB.
	BodyCap int
	// LogStatus decides whether a response with this status code is written to
	// the evidence ledger. Nil logs every flow. The engine uses it to drop the
	// flood of 404s a content brute-forcer generates while keeping real hits.
	LogStatus func(status int) bool
	// UserAgent, when set, replaces the User-Agent header on every forwarded
	// request. This is an OpSec control for authorized engagements: tools like
	// sqlmap/nikto/ffuf otherwise announce themselves with a tool-specific
	// User-Agent; a single generic value makes the traffic look uniform and
	// realistic instead of screaming "automated scanner".
	UserAgent string
	// ExtraHeaders are applied to every forwarded request (e.g. an engagement
	// marker header some rules of engagement require). They override existing
	// values of the same name.
	ExtraHeaders map[string]string
}

// Proxy is a running egress proxy bound to a local port.
type Proxy struct {
	opt       Options
	ln        net.Listener
	transport *http.Transport
	wg        sync.WaitGroup

	mu      sync.Mutex
	allowed int
	denied  int
	conns   map[net.Conn]struct{}
	closing bool
}

// New builds a proxy (call Start to listen).
func New(opt Options) *Proxy {
	if opt.BodyCap <= 0 {
		opt.BodyCap = 64 << 10
	}
	return &Proxy{
		opt:   opt,
		conns: map[net.Conn]struct{}{},
		transport: &http.Transport{
			DisableCompression:    true, // keep bodies as-sent for faithful evidence
			ForceAttemptHTTP2:     false,
			MaxIdleConns:          50,
			IdleConnTimeout:       60 * time.Second,
			TLSHandshakeTimeout:   15 * time.Second,
			ResponseHeaderTimeout: 60 * time.Second,
		},
	}
}

// Start begins listening on 127.0.0.1 on an ephemeral port.
func (p *Proxy) Start() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	p.ln = ln
	p.wg.Add(1)
	go p.acceptLoop()
	return nil
}

// Addr is the host:port tools should use as their proxy.
func (p *Proxy) Addr() string {
	if p.ln == nil {
		return ""
	}
	return p.ln.Addr().String()
}

// Stats returns allowed/denied connection counts.
func (p *Proxy) Stats() (allowed, denied int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.allowed, p.denied
}

// Close stops the listener, force-closes any live connections (so keep-alive
// goroutines parked in ReadRequest return at once), and waits for them.
func (p *Proxy) Close() {
	if p.ln != nil {
		_ = p.ln.Close()
	}
	p.mu.Lock()
	p.closing = true
	for c := range p.conns {
		_ = c.Close()
	}
	p.mu.Unlock()
	p.wg.Wait()
	p.transport.CloseIdleConnections()
}

func (p *Proxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closing {
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *Proxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

func (p *Proxy) acceptLoop() {
	defer p.wg.Done()
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return // listener closed
		}
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			p.handle(c)
		}()
	}
}

func (p *Proxy) handle(conn net.Conn) {
	defer conn.Close()
	if !p.track(conn) {
		return
	}
	defer p.untrack(conn)
	_ = conn.SetDeadline(time.Now().Add(5 * time.Minute))
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method == http.MethodConnect {
		p.handleConnect(conn, req)
		return
	}
	p.handlePlainHTTP(conn, req)
}

// handlePlainHTTP serves proxy-style absolute-URI HTTP requests.
func (p *Proxy) handlePlainHTTP(conn net.Conn, req *http.Request) {
	host := req.URL.Host
	if host == "" {
		host = req.Host
	}
	if d := p.opt.Policy.AllowAddr(host); !d.Allowed {
		p.deny(conn, host, d.Reason)
		return
	}
	p.markAllowed()
	req.URL.Scheme = "http"
	if req.URL.Host == "" {
		req.URL.Host = req.Host
	}
	p.forward(conn, req, hostOnly(host))
}

// handleConnect admits an HTTPS tunnel (scope-checked) and MITMs it.
func (p *Proxy) handleConnect(conn net.Conn, req *http.Request) {
	target := req.Host // host:port
	if d := p.opt.Policy.AllowAddr(target); !d.Allowed {
		p.markDenied()
		p.audit(target, d.Reason)
		// Tell the client why, then close.
		_, _ = io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
		return
	}
	p.markAllowed()
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	host := hostOnly(target)
	tlsConn := tls.Server(conn, p.opt.CA.serverTLS(host))
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()
	_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Minute))
	br := bufio.NewReader(tlsConn)
	for {
		r, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		r.URL.Scheme = "https"
		r.URL.Host = host
		if !p.forward(tlsConn, r, host) {
			return
		}
	}
}

// forward relays one request upstream, streams the response back to the client,
// and records the capped request/response as evidence. It returns whether the
// connection may be reused for another request.
func (p *Proxy) forward(client io.Writer, req *http.Request, host string) bool {
	reqCap := &capBuf{cap: p.opt.BodyCap}
	var body io.Reader
	if req.Body != nil {
		body = io.TeeReader(req.Body, reqCap)
	}
	outReq, err := http.NewRequest(req.Method, req.URL.String(), body)
	if err != nil {
		writeStatus(client, 400, "bad request")
		return false
	}
	copyHeaders(outReq.Header, req.Header)
	outReq.Header.Del("Accept-Encoding") // request plaintext for readable evidence
	// OpSec: normalize the User-Agent (and any required engagement headers) across
	// every tool so the traffic looks uniform rather than tool-fingerprinted.
	if p.opt.UserAgent != "" {
		outReq.Header.Set("User-Agent", p.opt.UserAgent)
	}
	for k, v := range p.opt.ExtraHeaders {
		outReq.Header.Set(k, v)
	}
	outReq.ContentLength = req.ContentLength

	resp, err := p.transport.RoundTrip(outReq)
	if err != nil {
		writeStatus(client, 502, "upstream error: "+err.Error())
		p.logFlow(req, host, 0, reqCap, nil)
		return false
	}
	respCap := &capBuf{cap: p.opt.BodyCap}
	// Tee the response body into the capture buffer as resp.Write streams it to
	// the client, so we never buffer the whole body.
	orig := resp.Body
	resp.Body = readCloser{io.TeeReader(orig, respCap), orig}
	stripHopByHop(resp.Header)
	err = resp.Write(client)
	_ = orig.Close()
	if p.opt.LogStatus == nil || p.opt.LogStatus(resp.StatusCode) {
		p.logFlow(req, host, resp.StatusCode, reqCap, &respMeta{status: resp.StatusCode, cap: respCap, header: resp.Header})
	}
	if err != nil {
		return false
	}
	return !req.Close && !resp.Close
}

type respMeta struct {
	status int
	cap    *capBuf
	header http.Header
}

// logFlow writes one traffic record to the evidence ledger.
func (p *Proxy) logFlow(req *http.Request, host string, status int, reqCap *capBuf, rm *respMeta) {
	if p.opt.Evidence == nil {
		return
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", req.Method, req.URL.RequestURI())
	fmt.Fprintf(&b, "Host: %s\r\n", req.URL.Host)
	writeHeaders(&b, req.Header)
	b.WriteString("\r\n")
	if reqCap != nil && reqCap.buf.Len() > 0 {
		b.Write(reqCap.buf.Bytes())
		if reqCap.truncated {
			b.WriteString("\r\n…[request body truncated]")
		}
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n===== HUITZ RESPONSE =====\r\n\r\n")
	meta := map[string]string{
		"host": host, "method": req.Method, "url": req.URL.String(),
	}
	if rm != nil {
		fmt.Fprintf(&b, "HTTP/1.1 %d\r\n", rm.status)
		writeHeaders(&b, rm.header)
		b.WriteString("\r\n")
		if rm.cap != nil {
			b.Write(rm.cap.buf.Bytes())
			if rm.cap.truncated {
				b.WriteString("\r\n…[response body truncated]")
			}
		}
		meta["status"] = fmt.Sprintf("%d", rm.status)
	} else {
		b.WriteString("(no response: upstream error)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := p.opt.Evidence.Log(ctx, p.opt.TaskID, domain.EvidenceTraffic, b.Bytes(), meta); err != nil {
		slog.Warn("proxy: evidence log failed", "task", p.opt.TaskID, "err", err.Error())
	}
}

func (p *Proxy) deny(conn net.Conn, host, reason string) {
	p.markDenied()
	p.audit(host, reason)
	body := fmt.Sprintf("HUITZ egress proxy blocked an out-of-scope request.\nhost: %s\nreason: %s\n", host, reason)
	fmt.Fprintf(conn, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		len(body), body)
}

func (p *Proxy) audit(host, reason string) {
	if p.opt.Store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = p.opt.Store.Audit(ctx, domain.AuditEvent{
		CompanyID: p.opt.CompanyID, TaskID: p.opt.TaskID,
		Kind: "egress.denied", Message: "blocked out-of-scope egress to " + host,
		Fields: map[string]string{"host": host, "reason": reason},
	})
}

func (p *Proxy) markAllowed() { p.mu.Lock(); p.allowed++; p.mu.Unlock() }
func (p *Proxy) markDenied()  { p.mu.Lock(); p.denied++; p.mu.Unlock() }

// --- helpers ---

type readCloser struct {
	io.Reader
	io.Closer
}

// capBuf captures up to cap bytes and notes truncation; writes always "succeed".
type capBuf struct {
	buf       bytes.Buffer
	cap       int
	truncated bool
}

func (c *capBuf) Write(p []byte) (int, error) {
	if room := c.cap - c.buf.Len(); room > 0 {
		if room >= len(p) {
			c.buf.Write(p)
		} else {
			c.buf.Write(p[:room])
			c.truncated = true
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil
}

func copyHeaders(dst, src http.Header) {
	for k, vs := range src {
		if hopByHop[http.CanonicalHeaderKey(k)] {
			continue
		}
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
}

func stripHopByHop(h http.Header) {
	for k := range h {
		if hopByHop[http.CanonicalHeaderKey(k)] {
			h.Del(k)
		}
	}
}

func writeHeaders(w io.Writer, h http.Header) {
	for k, vs := range h {
		for _, v := range vs {
			fmt.Fprintf(w, "%s: %s\r\n", k, v)
		}
	}
}

func writeStatus(w io.Writer, code int, msg string) {
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		code, http.StatusText(code), len(msg), msg)
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return strings.Trim(hostport, "[]")
}
