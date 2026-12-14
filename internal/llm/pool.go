package llm

import (
	"errors"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/fernandocadena/huitz/internal/config"
)

// RoleAny matches any role; a profile with no roles serves everything.
const RoleAny = "any"

// member is one profile in the pool plus its live provider and health.
type member struct {
	profile  config.LLMProfile
	provider Provider
	// fails is the consecutive-failure count; when it crosses the threshold the
	// member is benched until downUntil.
	fails     int
	downUntil time.Time
}

func (m *member) serves(role string) bool {
	if len(m.profile.Roles) == 0 {
		return true
	}
	for _, r := range m.profile.Roles {
		r = strings.ToLower(strings.TrimSpace(r))
		if r == RoleAny || r == role {
			return true
		}
	}
	return false
}

// Pool routes completions across named profiles by role, with priority ordering,
// consecutive-failure health tracking and a cooldown before a benched profile is
// retried. It is safe for concurrent use.
type Pool struct {
	mu        sync.Mutex
	members   []*member
	threshold int           // consecutive failures before benching
	cooldown  time.Duration // how long a benched member stays down
}

// Health is a point-in-time view of one profile's status.
type Health struct {
	Name     string   `json:"name"`
	Provider string   `json:"provider"`
	Model    string   `json:"model"`
	Roles    []string `json:"roles,omitempty"`
	Priority int      `json:"priority"`
	Healthy  bool     `json:"healthy"`
	Fails    int      `json:"consecutive_fails"`
}

// NewPool builds a pool from profiles. Each profile is instantiated eagerly so a
// misconfiguration surfaces at startup; a profile that fails to build is skipped
// with its error collected. At least one working profile is required.
func NewPool(profiles []config.LLMProfile) (*Pool, error) {
	p := &Pool{threshold: 2, cooldown: 2 * time.Minute}
	var errs []string
	for i, prof := range profiles {
		if prof.Name == "" {
			prof.Name = prof.Model
			if prof.Name == "" {
				prof.Name = prof.Provider
			}
		}
		prov, err := New(prof)
		if err != nil {
			errs = append(errs, prof.Name+": "+err.Error())
			continue
		}
		_ = i
		p.members = append(p.members, &member{profile: prof, provider: prov})
	}
	if len(p.members) == 0 {
		if len(errs) > 0 {
			return nil, errors.New("llm pool: no usable profile: " + strings.Join(errs, "; "))
		}
		return nil, errors.New("llm pool: no profiles configured")
	}
	return p, nil
}

// Provider returns the preferred healthy provider for a role, its profile name,
// and whether the choice is a fallback (no healthy profile served the role, so a
// benched or any-role one was used). It never returns nil when the pool is
// non-empty.
func (p *Pool) Provider(role string) (Provider, string, bool) {
	role = strings.ToLower(strings.TrimSpace(role))
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()

	// Candidates that serve the role, healthy first, then by priority.
	healthy := p.pick(role, now, true)
	if healthy != nil {
		return healthy.provider, healthy.profile.Name, false
	}
	// No healthy role match: try any healthy profile (cross-role fallback).
	if any := p.pick(RoleAny, now, true); any != nil {
		return any.provider, any.profile.Name, true
	}
	// Everything is benched: use the best role match regardless of health.
	if benched := p.pick(role, now, false); benched != nil {
		return benched.provider, benched.profile.Name, true
	}
	// Last resort: the first member.
	return p.members[0].provider, p.members[0].profile.Name, true
}

func (p *Pool) pick(role string, now time.Time, onlyHealthy bool) *member {
	var cands []*member
	for _, m := range p.members {
		if role != RoleAny && !m.serves(role) {
			continue
		}
		if onlyHealthy && now.Before(m.downUntil) {
			continue
		}
		cands = append(cands, m)
	}
	if len(cands) == 0 {
		return nil
	}
	sort.SliceStable(cands, func(i, j int) bool {
		return cands[i].profile.Priority < cands[j].profile.Priority
	})
	return cands[0]
}

// Report records the outcome of a completion against a profile so the pool can
// bench a failing one and recover a healed one.
func (p *Pool) Report(name string, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, m := range p.members {
		if m.profile.Name != name {
			continue
		}
		if ok {
			m.fails = 0
			m.downUntil = time.Time{}
			return
		}
		m.fails++
		if m.fails >= p.threshold {
			m.downUntil = time.Now().Add(p.cooldown)
		}
		return
	}
}

// Snapshot reports the health of every profile for display.
func (p *Pool) Snapshot() []Health {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	out := make([]Health, 0, len(p.members))
	for _, m := range p.members {
		out = append(out, Health{
			Name:     m.profile.Name,
			Provider: m.provider.Name(),
			Model:    m.provider.Model(),
			Roles:    m.profile.Roles,
			Priority: m.profile.Priority,
			Healthy:  now.After(m.downUntil) || m.downUntil.IsZero(),
			Fails:    m.fails,
		})
	}
	return out
}
