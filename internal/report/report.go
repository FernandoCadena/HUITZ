// Package report turns an engagement into a deliverable: it assembles a
// company's findings, the receipts that prove them (bound commands and the
// tamper-evident evidence ledger), the retest history, the discovered asset
// graph, the exploration coverage, and an integrity statement over the
// evidence — then renders it to Markdown or self-contained HTML.
//
// The report is the point of the whole platform: autonomous testing that keeps
// its receipts. Everything here is read-only; building a report never runs a
// tool or mutates state.
package report

import (
	"context"
	"sort"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/evidence"
	"github.com/fernandocadena/huitz/internal/store"
)

// Builder assembles reports from the store and (optionally) the evidence ledger.
type Builder struct {
	st  *store.Store
	led *evidence.Logger
}

// New builds a report Builder. led may be nil (then the integrity section is
// omitted and receipts fall back to bound command output).
func New(st *store.Store, led *evidence.Logger) *Builder {
	return &Builder{st: st, led: led}
}

// Model is the fully assembled, render-agnostic report for one engagement.
type Model struct {
	Company     domain.Company `json:"company"`
	GeneratedAt time.Time      `json:"generated_at"`
	Version     string         `json:"version"`

	Scope  []domain.ScopeRule `json:"scope"`
	Assets []domain.Asset     `json:"assets"`
	Tasks  []domain.Task      `json:"tasks"`

	// Findings are ordered most-severe first, each with its receipts.
	Findings []FindingView `json:"findings"`
	// SeverityCounts tallies confirmed/proposed findings by severity.
	SeverityCounts map[domain.Severity]int `json:"severity_counts"`
	// OpenCount excludes findings marked resolved/rejected.
	OpenCount int `json:"open_count"`

	// Coverage summarizes the exploration frontier across all tasks.
	Coverage CoverageSummary `json:"coverage"`

	// Conclusions are the validated "truths" the agent established across the
	// engagement (ordered newest first).
	Conclusions []domain.Conclusion `json:"conclusions,omitempty"`

	// Loot is the intelligence harvested across the engagement (credentials,
	// tokens, critical paths, logs, system info). Sensitive; newest first.
	Loot []domain.Loot `json:"loot,omitempty"`

	// Chains are the attack-chain steps per task (the exploitation scenarios).
	Chains []domain.ChainStep `json:"chains,omitempty"`

	// Integrity is the evidence-ledger verification over the whole engagement.
	Integrity *evidence.Report `json:"integrity,omitempty"`
}

// FindingView is one finding plus everything that backs it.
type FindingView struct {
	Finding  domain.Finding    `json:"finding"`
	Assets   []domain.Asset    `json:"assets,omitempty"`
	Commands []domain.Command  `json:"commands,omitempty"`
	Evidence []domain.Evidence `json:"evidence,omitempty"`
	Retests  []domain.Retest   `json:"retests,omitempty"`
}

// CoverageSummary aggregates coverage items across the engagement's tasks.
type CoverageSummary struct {
	Total   int `json:"total"`
	Covered int `json:"covered"`
	Pending int `json:"pending"`
	Active  int `json:"active"`
	Skipped int `json:"skipped"`
	// Gaps lists the surfaces still pending or active (the work not finished).
	Gaps []domain.CoverageItem `json:"gaps,omitempty"`
}

// severityRank orders severities most-severe first.
var severityRank = map[domain.Severity]int{
	domain.SevCritical: 0,
	domain.SevHigh:     1,
	domain.SevMedium:   2,
	domain.SevLow:      3,
	domain.SevInfo:     4,
}

// Build assembles the engagement report for a company.
func (b *Builder) Build(ctx context.Context, companyID, version string) (*Model, error) {
	company, err := b.st.GetCompany(ctx, companyID)
	if err != nil {
		return nil, err
	}
	m := &Model{
		Company:        company,
		GeneratedAt:    time.Now().UTC(),
		Version:        version,
		SeverityCounts: map[domain.Severity]int{},
	}

	if m.Scope, err = b.st.ListScopeRules(ctx, companyID); err != nil {
		return nil, err
	}
	if m.Assets, err = b.st.ListAssets(ctx, companyID); err != nil {
		return nil, err
	}
	if m.Tasks, err = b.st.ListTasks(ctx, companyID); err != nil {
		return nil, err
	}

	// Index assets by ID so each finding can name what it affects.
	assetByID := make(map[string]domain.Asset, len(m.Assets))
	for _, a := range m.Assets {
		assetByID[a.ID] = a
	}

	findings, err := b.st.ListFindings(ctx, companyID)
	if err != nil {
		return nil, err
	}

	// Commands and evidence are per-task; cache per task so a company with many
	// findings over few tasks does not re-query.
	cmdCache := map[string]map[string]domain.Command{}
	evCache := map[string]map[string]domain.Evidence{}

	for _, f := range findings {
		fv := FindingView{Finding: f}
		for _, aid := range f.AssetIDs {
			if a, ok := assetByID[aid]; ok {
				fv.Assets = append(fv.Assets, a)
			}
		}
		if len(f.CommandIDs) > 0 {
			cmds := cmdCache[f.TaskID]
			if cmds == nil {
				cmds = map[string]domain.Command{}
				list, _ := b.st.ListCommands(ctx, f.TaskID)
				for _, c := range list {
					cmds[c.ID] = c
				}
				cmdCache[f.TaskID] = cmds
			}
			for _, cid := range f.CommandIDs {
				if c, ok := cmds[cid]; ok {
					fv.Commands = append(fv.Commands, c)
				}
			}
		}
		if len(f.EvidenceIDs) > 0 {
			evs := evCache[f.TaskID]
			if evs == nil {
				evs = map[string]domain.Evidence{}
				list, _ := b.st.ListEvidence(ctx, f.TaskID)
				for _, e := range list {
					evs[e.ID] = e
				}
				evCache[f.TaskID] = evs
			}
			for _, eid := range f.EvidenceIDs {
				if e, ok := evs[eid]; ok {
					fv.Evidence = append(fv.Evidence, e)
				}
			}
		}
		fv.Retests, _ = b.st.ListRetests(ctx, f.ID)

		m.Findings = append(m.Findings, fv)
		if f.State != domain.FindingResolved && f.State != domain.FindingRejected {
			m.SeverityCounts[f.Severity]++
			m.OpenCount++
		}
	}

	sort.SliceStable(m.Findings, func(i, j int) bool {
		ri, rj := severityRank[m.Findings[i].Finding.Severity], severityRank[m.Findings[j].Finding.Severity]
		if ri != rj {
			return ri < rj
		}
		return m.Findings[i].Finding.CreatedAt.Before(m.Findings[j].Finding.CreatedAt)
	})

	// Coverage across all tasks.
	for _, t := range m.Tasks {
		items, _ := b.st.ListCoverage(ctx, t.ID)
		for _, it := range items {
			m.Coverage.Total++
			switch it.Status {
			case domain.CoverageCovered:
				m.Coverage.Covered++
			case domain.CoveragePending:
				m.Coverage.Pending++
				m.Coverage.Gaps = append(m.Coverage.Gaps, it)
			case domain.CoverageActive:
				m.Coverage.Active++
				m.Coverage.Gaps = append(m.Coverage.Gaps, it)
			case domain.CoverageSkipped:
				m.Coverage.Skipped++
			}
		}
	}

	// Evidence integrity over the whole engagement (verify each task's ledger).
	if b.led != nil {
		agg := evidence.Report{OK: true}
		for _, t := range m.Tasks {
			rep, verr := b.led.Verify(ctx, t.ID)
			if verr != nil {
				continue
			}
			agg.Tasks += rep.Tasks
			agg.Records += rep.Records
			agg.Signed += rep.Signed
			if !rep.OK {
				agg.OK = false
			}
			agg.Problems = append(agg.Problems, rep.Problems...)
		}
		m.Integrity = &agg
	}

	m.Conclusions, _ = b.st.ListConclusionsForCompany(ctx, companyID)
	m.Loot, _ = b.st.ListLootByCompany(ctx, companyID)
	m.Chains, _ = b.st.ListChainByCompany(ctx, companyID)

	return m, nil
}

// Totals returns the count of findings (all states) in the model.
func (m *Model) Totals() int { return len(m.Findings) }
