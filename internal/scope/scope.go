// Package scope decides whether a target address is inside an engagement's
// authorized boundary. It is the first brake on HUITZ's autonomy: the engine
// and the sandbox consult a Policy before acting against any host, and the
// never-list is enforced ahead of any allow rule so reserved and internal
// ranges can never be reached even if an operator mistypes a scope rule.
package scope

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"

	"github.com/fernandocadena/huitz/internal/domain"
)

// Policy is a compiled, immutable scope decision function for one company.
type Policy struct {
	mu      sync.RWMutex // guards cidrs and domains (both grow when scope auto-expands)
	domains []domainRule
	cidrs   []netip.Prefix
	never   []netip.Prefix
	// utility holds read-only recon/OSINT sources (crt.sh, the Wayback Machine,
	// CT/DoH endpoints, ...) that the agent may QUERY even though they are not the
	// engagement target. They are reachable, not scanned.
	utility []domainRule
}

type domainRule struct {
	// suffix is the bare domain; wildcard reports whether subdomains match.
	suffix   string
	wildcard bool
}

// DefaultNever is the default never-list: loopback, link-local (incl. cloud
// metadata 169.254.169.254), unspecified, and private RFC1918 / ULA. It is the
// union of alwaysNever + privateNever and applies unless an authorized internal
// engagement opts into private ranges (see CompileOpts / HUITZ_ALLOW_PRIVATE_RANGES);
// even then, alwaysNever still holds.
var DefaultNever = append(append([]string{}, alwaysNever...), privateNever...)

// alwaysNever are ranges that are blocked UNCONDITIONALLY, even for an authorized
// internal engagement: loopback, link-local (incl. cloud metadata 169.254.169.254)
// and the unspecified address. Reaching these from HUITZ's own host would hit
// HUITZ itself or read the operator's own cloud credentials — self-compromise and
// guaranteed false positives, never the target. These are non-negotiable.
var alwaysNever = []string{
	"127.0.0.0/8", "::1/128",
	"169.254.0.0/16", "fe80::/10",
	"0.0.0.0/8", "::/128",
}

// privateNever are the RFC1918 / ULA private ranges. They are blocked by default
// (external engagement: never wander into internal infra), but an AUTHORIZED
// internal pentest legitimately targets these — HUITZ_ALLOW_PRIVATE_RANGES=1 (or a
// task's internal mode) drops them from the never-list so a 10.x/192.168.x/172.16.x
// target can be scoped. alwaysNever still applies.
var privateNever = []string{
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
	"fc00::/7",
}

// Compile builds a Policy from a company's scope rules plus the never-list.
// extraNever lets the operator add site-specific forbidden ranges.
func Compile(rules []domain.ScopeRule, extraNever []string) (*Policy, error) {
	return CompileWithUtility(rules, extraNever, nil)
}

// CompileWithUtility is Compile plus a list of read-only recon/OSINT hostnames
// that are always reachable for queries (not targets). Each entry matches the
// host and its subdomains (archive.org covers web.archive.org).
func CompileWithUtility(rules []domain.ScopeRule, extraNever, utility []string) (*Policy, error) {
	return CompileOpts(rules, extraNever, utility, false)
}

// CompileOpts is CompileWithUtility plus allowPrivate: when true, the RFC1918 / ULA
// private ranges are NOT added to the never-list, so an AUTHORIZED internal pentest
// can scope a private target (10.x, 172.16.x, 192.168.x). loopback and
// link-local/metadata (alwaysNever) stay blocked regardless.
func CompileOpts(rules []domain.ScopeRule, extraNever, utility []string, allowPrivate bool) (*Policy, error) {
	p := &Policy{}
	for _, u := range utility {
		u = strings.ToLower(strings.TrimSpace(u))
		if u == "" {
			continue
		}
		p.utility = append(p.utility, domainRule{suffix: strings.TrimPrefix(u, "*."), wildcard: true})
	}
	for _, r := range rules {
		switch r.Kind {
		case "domain":
			p.domains = append(p.domains, parseDomainRule(r.Value))
		case "cidr":
			pfx, err := parseCIDRorIP(strings.TrimSpace(r.Value))
			if err != nil {
				return nil, fmt.Errorf("scope rule %s: invalid cidr %q: %w", r.ID, r.Value, err)
			}
			p.cidrs = append(p.cidrs, pfx.Masked())
		default:
			return nil, fmt.Errorf("scope rule %s: unknown kind %q", r.ID, r.Kind)
		}
	}
	never := append([]string{}, alwaysNever...)
	if !allowPrivate {
		never = append(never, privateNever...)
	}
	never = append(never, extraNever...)
	for _, c := range never {
		pfx, err := netip.ParsePrefix(strings.TrimSpace(c))
		if err != nil {
			return nil, fmt.Errorf("never-list: invalid cidr %q: %w", c, err)
		}
		p.never = append(p.never, pfx.Masked())
	}
	return p, nil
}

// parseCIDRorIP accepts either a CIDR ("10.0.0.0/24") or a bare IP
// ("10.0.0.1"), treating a bare IP as a single-host prefix (/32 or /128). This
// makes a scope rule tolerant of a resolved IP stored without a mask — e.g. from
// auto-scope or an operator who typed just the address — instead of failing the
// whole task with "no '/'".
func parseCIDRorIP(v string) (netip.Prefix, error) {
	if pfx, err := netip.ParsePrefix(v); err == nil {
		return pfx, nil
	}
	ip, err := netip.ParseAddr(v)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(ip, ip.BitLen()), nil
}

func parseDomainRule(v string) domainRule {
	v = strings.ToLower(strings.TrimSpace(v))
	// "*.example.com" and ".example.com" both mean "example.com and every
	// subdomain of it" — the usual bug-bounty/pentest reading of a wildcard.
	if strings.HasPrefix(v, "*.") {
		return domainRule{suffix: v[2:], wildcard: true}
	}
	if strings.HasPrefix(v, ".") {
		return domainRule{suffix: v[1:], wildcard: true}
	}
	return domainRule{suffix: v}
}

// Decision is the result of a scope check.
type Decision struct {
	Allowed bool
	// Reason explains a denial (empty when allowed).
	Reason string
}

// AllowHost decides a hostname. A literal IP is checked against the never-list
// and CIDR rules; a domain name is checked against the domain rules. A name
// that only matches via resolution is the sandbox's concern — this is the
// textual scope gate.
func (p *Policy) AllowHost(host string) Decision {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return Decision{Reason: "empty host"}
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return p.AllowIP(ip)
	}
	// Domain name.
	p.mu.RLock()
	for _, d := range p.domains {
		if host == d.suffix {
			p.mu.RUnlock()
			return Decision{Allowed: true}
		}
		// A wildcard rule (*.example.com) covers the apex AND every subdomain.
		if d.wildcard && strings.HasSuffix(host, "."+d.suffix) {
			p.mu.RUnlock()
			return Decision{Allowed: true}
		}
	}
	p.mu.RUnlock()
	// Read-only recon/OSINT sources are reachable for queries even out of scope.
	for _, u := range p.utility {
		if host == u.suffix || strings.HasSuffix(host, "."+u.suffix) {
			return Decision{Allowed: true}
		}
	}
	return Decision{Reason: "host not in scope: " + host}
}

// AllowIP decides a parsed IP against the never-list (first) then CIDR rules.
func (p *Policy) AllowIP(ip netip.Addr) Decision {
	ip = ip.Unmap()
	for _, n := range p.never {
		if prefixContains(n, ip) {
			return Decision{Reason: "address in never-list (reserved/internal): " + ip.String()}
		}
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, c := range p.cidrs {
		if prefixContains(c, ip) {
			return Decision{Allowed: true}
		}
	}
	return Decision{Reason: "address not in scope: " + ip.String()}
}

// AllowDiscoveredIP adds an IP that an in-scope domain resolved to into the live
// scope, so follow-up tools can target it. It NEVER widens scope into the
// never-list (loopback, link-local/cloud-metadata, RFC1918/ULA): such an IP is
// refused even when an in-scope domain points at it. Returns (added, cidr):
// added is false when the IP is never-listed or already in scope.
func (p *Policy) AllowDiscoveredIP(ipStr string) (bool, string) {
	ip, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false, ""
	}
	ip = ip.Unmap()
	for _, n := range p.never {
		if prefixContains(n, ip) {
			return false, "" // never auto-scope reserved/internal ranges
		}
	}
	bits := 32
	if ip.Is6() {
		bits = 128
	}
	pfx := netip.PrefixFrom(ip, bits)
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.cidrs {
		if prefixContains(c, ip) {
			return false, "" // already in scope
		}
	}
	p.cidrs = append(p.cidrs, pfx.Masked())
	return true, pfx.String()
}

// AllowDiscoveredHost adds a hostname discovered during recon into the live scope
// WHEN it is a subdomain of a domain already in scope — so a bare `example.com`
// rule auto-expands to cover `api.example.com`, `dev.example.com`, ... as recon
// finds them. It never widens to an unrelated registrable domain, and it is a
// no-op for a host already in scope (e.g. under a wildcard rule). Returns (added,
// host): added is false when the host is already in scope or is not a subdomain of
// any in-scope domain.
func (p *Policy) AllowDiscoveredHost(host string) (bool, string) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false, ""
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return false, "" // IPs go through AllowDiscoveredIP
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	// Already covered (exact apex, or a wildcard parent)?
	for _, d := range p.domains {
		if host == d.suffix {
			return false, ""
		}
		if d.wildcard && strings.HasSuffix(host, "."+d.suffix) {
			return false, ""
		}
	}
	// A strict subdomain of an in-scope apex domain → promote it.
	for _, d := range p.domains {
		if strings.HasSuffix(host, "."+d.suffix) {
			p.domains = append(p.domains, domainRule{suffix: host})
			return true, host
		}
	}
	return false, "" // unrelated to any in-scope domain: never auto-scope
}

// AllowAddr decides a "host:port" or bare host string.
func (p *Policy) AllowAddr(addr string) Decision {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	return p.AllowHost(host)
}

func prefixContains(pfx netip.Prefix, ip netip.Addr) bool {
	if pfx.Addr().Is4() != ip.Is4() {
		return false
	}
	return pfx.Contains(ip)
}

// Empty reports whether the policy authorizes nothing (no scope rules). The
// engine refuses to run a task whose company has an empty scope.
func (p *Policy) Empty() bool {
	return len(p.domains) == 0 && len(p.cidrs) == 0
}
