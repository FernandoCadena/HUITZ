package engine

import (
	"context"

	"github.com/fernandocadena/huitz/internal/domain"
)

// defaultAgentProfiles are the personas HUITZ seeds on first run. They are plain
// data an operator can edit later; the skill ids reference the shared library.
var defaultAgentProfiles = []domain.AgentProfile{
	{
		Name:    "recon",
		Role:    "Passive + active reconnaissance: map the attack surface, enumerate hosts, services and endpoints.",
		Enabled: true,
		Instructions: "Focus on breadth and accuracy. Prefer passive and low-impact discovery (DNS, " +
			"service/version detection, HTTP fingerprinting, content discovery) before anything intrusive. " +
			"Record every host, service and endpoint as an asset and keep the coverage frontier current.",
		Skills: []string{"subdomain-enum", "web-quick-triage"},
	},
	{
		Name:    "web-app",
		Role:    "Web application testing: auth, access control, injection and business-logic flaws.",
		Enabled: true,
		Instructions: "Probe one web surface at a time. Favor safe, reversible checks and demonstrate issues " +
			"with the smallest proof that is convincing. Bind every finding to the command and captured flow " +
			"that proves it. Ask the operator before any action that could modify or destroy data.",
		Skills: []string{"web-quick-triage", "offensive-sqli", "offensive-business-logic"},
	},
	{
		Name:    "exploit-review",
		Role:    "Validate and triage findings: confirm reproducibility, rate severity, drop false positives.",
		Enabled: true,
		Instructions: "Be skeptical. Re-examine the evidence behind each proposed finding, confirm it reproduces, " +
			"and reject anything not clearly demonstrated. Prefer precise severity over inflation.",
		Skills: []string{},
	},
}

// SeedDefaultAgents installs the built-in agent profiles when none exist yet.
func (e *Engine) SeedDefaultAgents(ctx context.Context) error {
	n, err := e.Store.CountAgents(ctx)
	if err != nil {
		return err
	}
	if n > 0 {
		return nil
	}
	for _, p := range defaultAgentProfiles {
		if _, err := e.Store.UpsertAgent(ctx, p); err != nil {
			return err
		}
	}
	return nil
}
