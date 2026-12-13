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
		{"corp.example.com", false}, // wildcard needs a subdomain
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
