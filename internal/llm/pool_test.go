package llm

import (
	"context"
	"testing"
	"time"

	"github.com/fernandocadena/huitz/internal/config"
)

type stubProvider struct{ name string }

func (s stubProvider) Chat(context.Context, Request) (Response, error) { return Response{}, nil }
func (s stubProvider) Name() string                                    { return "stub" }
func (s stubProvider) Model() string                                   { return s.name }

func poolOf(profs ...config.LLMProfile) *Pool {
	p := &Pool{threshold: 2, cooldown: 50 * time.Millisecond}
	for _, pr := range profs {
		p.members = append(p.members, &member{profile: pr, provider: stubProvider{name: pr.Name}})
	}
	return p
}

func TestPoolRoutesByRoleAndPriority(t *testing.T) {
	p := poolOf(
		config.LLMProfile{Name: "big", Roles: []string{"planner"}, Priority: 0},
		config.LLMProfile{Name: "fast", Roles: []string{"worker"}, Priority: 0},
		config.LLMProfile{Name: "fast2", Roles: []string{"worker"}, Priority: 1},
	)
	if _, name, fb := p.Provider("planner"); name != "big" || fb {
		t.Fatalf("planner -> %s fb=%v, want big", name, fb)
	}
	if _, name, _ := p.Provider("worker"); name != "fast" {
		t.Fatalf("worker -> %s, want fast (lower priority)", name)
	}
}

func TestPoolBenchesAndFallsBack(t *testing.T) {
	p := poolOf(
		config.LLMProfile{Name: "primary", Roles: []string{"worker"}, Priority: 0},
		config.LLMProfile{Name: "backup", Roles: []string{"worker", "any"}, Priority: 1},
	)
	// Two failures bench "primary".
	p.Report("primary", false)
	p.Report("primary", false)
	_, name, fb := p.Provider("worker")
	if name != "backup" {
		t.Fatalf("after benching primary, worker -> %s, want backup", name)
	}
	_ = fb
	// Health snapshot reflects the bench.
	for _, h := range p.Snapshot() {
		if h.Name == "primary" && h.Healthy {
			t.Fatal("primary should be unhealthy")
		}
	}
	// Recovery on success.
	p.Report("primary", true)
	if _, name, _ := p.Provider("worker"); name != "primary" {
		t.Fatalf("after recovery, worker -> %s, want primary", name)
	}
}

func TestPoolCrossRoleFallback(t *testing.T) {
	p := poolOf(
		config.LLMProfile{Name: "generalist", Roles: []string{"any"}, Priority: 0},
	)
	// No judge-specific profile; "any" serves it, not flagged as fallback since
	// it legitimately serves the role via "any".
	if _, name, _ := p.Provider("judge"); name != "generalist" {
		t.Fatalf("judge -> %s, want generalist", name)
	}
}
