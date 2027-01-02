package scope

import (
	"net/netip"
	"testing"

	"github.com/fernandocadena/huitz/internal/domain"
)

func mustPolicy(t *testing.T, rules []domain.ScopeRule) *Policy {
	t.Helper()
	p, err := Compile(rules, nil)
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	return p
}

func TestDomainScope(t *testing.T) {
	p := mustPolicy(t, []domain.ScopeRule{
		{ID: "1", Kind: "domain", Value: "example.com"},
		{ID: "2", Kind: "domain", Value: "*.corp.example.com"},
	})
	cases := []struct {
		host string
		want bool
	}{
		{"example.com", true},
		{"EXAMPLE.COM", true},
		{"api.corp.example.com", true},
		{"deep.api.corp.example.com", true},
		{"example.org", false},
		{"notexample.com", false},
		{"corp.example.com", true}, // wildcard covers the apex too
	}
	for _, c := range cases {
		if got := p.AllowHost(c.host).Allowed; got != c.want {
			t.Errorf("AllowHost(%q)=%v want %v", c.host, got, c.want)
		}
	}
}

func TestCIDRScope(t *testing.T) {
	p := mustPolicy(t, []domain.ScopeRule{
		{ID: "1", Kind: "cidr", Value: "203.0.113.0/24"},
	})
	if !p.AllowHost("203.0.113.10").Allowed {
		t.Error("in-range IP should be allowed")
	}
	if p.AllowHost("203.0.114.1").Allowed {
		t.Error("out-of-range IP should be denied")
	}
}

// The never-list must win even when a scope rule would allow the address: an
// operator who mistakenly scopes an internal range must not reach it.
func TestNeverListBeatsScope(t *testing.T) {
	p := mustPolicy(t, []domain.ScopeRule{
		{ID: "1", Kind: "cidr", Value: "10.0.0.0/8"},     // mistaken internal scope
		{ID: "2", Kind: "cidr", Value: "169.254.0.0/16"}, // mistaken metadata scope
	})
	for _, ip := range []string{"10.1.2.3", "169.254.169.254", "127.0.0.1"} {
		d := p.AllowIP(netip.MustParseAddr(ip))
		if d.Allowed {
			t.Errorf("never-list address %q was allowed: %+v", ip, d)
		}
	}
}

func TestAllowAddrWithPort(t *testing.T) {
	p := mustPolicy(t, []domain.ScopeRule{{ID: "1", Kind: "domain", Value: "example.com"}})
	if !p.AllowAddr("example.com:443").Allowed {
		t.Error("host:port in scope should be allowed")
	}
}

func TestEmptyPolicy(t *testing.T) {
	if !mustPolicy(t, nil).Empty() {
		t.Error("policy with no rules should be Empty")
	}
	p := mustPolicy(t, []domain.ScopeRule{{ID: "1", Kind: "domain", Value: "example.com"}})
	if p.Empty() {
		t.Error("policy with a rule should not be Empty")
	}
}

func TestAllowDiscoveredIP(t *testing.T) {
	p, err := Compile([]domain.ScopeRule{{Kind: "domain", Value: "testfire.net"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// A public IP resolved from the in-scope domain is added and then allowed.
	if p.AllowIP(mustAddr(t, "65.61.137.117")).Allowed {
		t.Fatal("IP should not be in scope before discovery")
	}
	added, cidr := p.AllowDiscoveredIP("65.61.137.117")
	if !added || cidr != "65.61.137.117/32" {
		t.Fatalf("expected add, got added=%v cidr=%q", added, cidr)
	}
	if !p.AllowIP(mustAddr(t, "65.61.137.117")).Allowed {
		t.Fatal("IP should be allowed after discovery")
	}
	// Second time: already in scope, not re-added.
	if again, _ := p.AllowDiscoveredIP("65.61.137.117"); again {
		t.Fatal("should not re-add an IP already in scope")
	}
	// Never-list IPs are NEVER auto-scoped, even if a domain resolves there.
	for _, bad := range []string{"127.0.0.1", "10.1.2.3", "192.168.0.5", "169.254.169.254", "172.16.0.9"} {
		if added, _ := p.AllowDiscoveredIP(bad); added {
			t.Fatalf("never-list IP %s must not be auto-scoped", bad)
		}
		if p.AllowIP(mustAddr(t, bad)).Allowed {
			t.Fatalf("never-list IP %s must stay blocked", bad)
		}
	}
}

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestWildcardScopeCoversApexAndSubdomains(t *testing.T) {
	p, err := Compile([]domain.ScopeRule{{ID: "1", Kind: "domain", Value: "*.example.com"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	allow := []string{"example.com", "www.example.com", "a.b.example.com"}
	for _, h := range allow {
		if d := p.AllowHost(h); !d.Allowed {
			t.Errorf("wildcard should allow %q: %s", h, d.Reason)
		}
	}
	deny := []string{"notexample.com", "example.com.evil.com", "evil.com"}
	for _, h := range deny {
		if d := p.AllowHost(h); d.Allowed {
			t.Errorf("wildcard should NOT allow %q", h)
		}
	}
	// ".example.com" form behaves the same.
	p2, _ := Compile([]domain.ScopeRule{{ID: "2", Kind: "domain", Value: ".example.com"}}, nil)
	if !p2.AllowHost("example.com").Allowed || !p2.AllowHost("api.example.com").Allowed {
		t.Error(".example.com should cover apex and subdomains")
	}
}

func TestUtilityReconHostsAllowed(t *testing.T) {
	rules := []domain.ScopeRule{{Kind: "domain", Value: "*.example.com"}}
	p, err := CompileWithUtility(rules, nil, []string{"crt.sh", "archive.org"})
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"crt.sh", "web.archive.org", "archive.org"} {
		if d := p.AllowHost(h); !d.Allowed {
			t.Errorf("utility host %q should be allowed: %s", h, d.Reason)
		}
	}
	// A non-utility third party stays refused; the target is still in scope.
	if d := p.AllowHost("evil.com"); d.Allowed {
		t.Error("evil.com should not be allowed")
	}
	if d := p.AllowHost("api.example.com"); !d.Allowed {
		t.Error("in-scope target should be allowed")
	}
}

func TestAllowDiscoveredHost(t *testing.T) {
	// apex-only rule → subdomain auto-expands
	p, err := Compile([]domain.ScopeRule{{Kind: "domain", Value: "example.com"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if p.AllowHost("api.example.com").Allowed {
		t.Fatal("subdomain should start out of scope under an apex-only rule")
	}
	added, h := p.AllowDiscoveredHost("api.example.com")
	if !added || h != "api.example.com" {
		t.Fatalf("expected api.example.com added, got added=%v h=%q", added, h)
	}
	if !p.AllowHost("api.example.com").Allowed {
		t.Fatal("subdomain should be in scope after auto-expand")
	}
	// idempotent
	if added, _ := p.AllowDiscoveredHost("api.example.com"); added {
		t.Fatal("re-adding should be a no-op")
	}
	// unrelated domain never auto-scoped
	if added, _ := p.AllowDiscoveredHost("evil.com"); added {
		t.Fatal("unrelated registrable domain must not auto-scope")
	}
	// an IP is handled elsewhere
	if added, _ := p.AllowDiscoveredHost("1.2.3.4"); added {
		t.Fatal("IPs are not host-auto-scoped here")
	}
	// wildcard rule already covers subdomains → no-op
	pw, _ := Compile([]domain.ScopeRule{{Kind: "domain", Value: "*.wild.com"}}, nil)
	if added, _ := pw.AllowDiscoveredHost("a.wild.com"); added {
		t.Fatal("wildcard already covers subdomains")
	}
}

func TestAllowPrivateRangesOptIn(t *testing.T) {
	rules := []domain.ScopeRule{{Kind: "cidr", Value: "10.20.30.0/24"}}
	// default: private target blocked by never-list even if scoped
	def, err := CompileOpts(rules, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if def.AllowHost("10.20.30.40").Allowed {
		t.Fatal("private target must be blocked by default")
	}
	// internal mode: private target allowed
	intl, err := CompileOpts(rules, nil, nil, true)
	if err != nil {
		t.Fatal(err)
	}
	if !intl.AllowHost("10.20.30.40").Allowed {
		t.Fatal("private target should be allowed with allowPrivate + scope rule")
	}
	// but metadata / loopback stay blocked even in internal mode
	for _, ip := range []string{"169.254.169.254", "127.0.0.1"} {
		if intl.AllowHost(ip).Allowed {
			t.Fatalf("%s must stay blocked even in internal mode", ip)
		}
	}
	// and a private IP NOT in scope is still refused (scope still applies)
	if intl.AllowHost("192.168.1.5").Allowed {
		t.Fatal("private IP outside scope must still be refused")
	}
}
