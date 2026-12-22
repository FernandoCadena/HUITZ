package engine

import (
	"context"
	"log/slog"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/proxy"
	"github.com/fernandocadena/huitz/internal/scope"
)

// startEgress brings up a per-task scope-enforcing egress proxy and returns the
// environment to inject into spawned tools plus a stop function. When egress is
// disabled or unwired, it returns no env and a no-op stop, so the engine keeps
// working with the argv scope pre-check alone.
func (e *Engine) startEgress(ctx context.Context, task domain.Task, policy *scope.Policy) ([]string, func()) {
	noop := func() {}
	if !e.Egress || e.CA == nil || e.Evidence == nil || !e.Cfg.AllowToolExec {
		return nil, noop
	}
	p := proxy.New(proxy.Options{
		Policy:    policy,
		CA:        e.CA,
		Evidence:  e.Evidence,
		Store:     e.Store,
		TaskID:    task.ID,
		CompanyID: task.CompanyID,
		LogStatus: evidenceCaptureFilter(e.Cfg.EvidenceCapture),
		UserAgent: e.Cfg.UserAgent,
	})
	if err := p.Start(); err != nil {
		slog.Warn("egress proxy failed to start; falling back to argv scope pre-check only",
			"task", task.ID, "err", err.Error())
		return nil, noop
	}
	e.audit(ctx, task, "egress.proxy", "scope-enforcing egress proxy started",
		map[string]string{"addr": p.Addr()})
	return proxyEnv(p.Addr(), e.CA.CertPath()), func() {
		allowed, denied := p.Stats()
		e.audit(ctx, task, "egress.proxy_stopped", "egress proxy stopped", map[string]string{
			"allowed": itoa(allowed), "denied": itoa(denied),
		})
		p.Close()
	}
}

// proxyEnv is the environment that points HTTP(S) tooling at the proxy and makes
// it trust (only) the HUITZ MITM CA. NO_PROXY is cleared so nothing is exempted.
func proxyEnv(addr, caPath string) []string {
	px := "http://" + addr
	return []string{
		"HTTP_PROXY=" + px, "http_proxy=" + px,
		"HTTPS_PROXY=" + px, "https_proxy=" + px,
		"ALL_PROXY=" + px, "all_proxy=" + px,
		"NO_PROXY=", "no_proxy=",
		"SSL_CERT_FILE=" + caPath,
		"CURL_CA_BUNDLE=" + caPath,
		"REQUESTS_CA_BUNDLE=" + caPath,
		"GIT_SSL_CAINFO=" + caPath,
		"NODE_EXTRA_CA_CERTS=" + caPath,
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// evidenceCaptureFilter maps the HUITZ_EVIDENCE_CAPTURE mode to a status filter
// for the egress proxy. "all" logs everything; "2xx" logs only successful
// responses; "interesting" (default) logs everything except the 404 flood a
// content brute-forcer produces.
func evidenceCaptureFilter(mode string) func(int) bool {
	switch mode {
	case "all":
		return nil // log every flow
	case "2xx", "200":
		return func(s int) bool { return s >= 200 && s < 300 }
	default: // "interesting"
		return func(s int) bool { return s != 404 }
	}
}
