package engine

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/fernandocadena/huitz/internal/domain"
	"github.com/fernandocadena/huitz/internal/guard"
	"github.com/fernandocadena/huitz/internal/llm"
	"github.com/fernandocadena/huitz/internal/sandbox"
	"github.com/fernandocadena/huitz/internal/scope"
)

// runPlannerWorker drives a task with a two-level loop: a planner selects the
// next surface from the coverage frontier and dispatches a bounded worker to
// explore it; the worker runs tools, records assets/findings/evidence and marks
// coverage, then reports back so the planner decides the next move.
//
// Approvals do not hard-block in this mode: a worker queues an intrusive action
// for the operator and reports it, and the planner keeps exploring other
// surfaces. Deep interactive approve/resume stays in the single-agent mode.
func (e *Engine) runPlannerWorker(ctx context.Context, p *planner) error {
	e.audit(ctx, p.task, "task.running", "planner-worker orchestrator started",
		map[string]string{"provider": p.provider.Name(), "model": p.provider.Model()})

	for {
		if st := guard.CheckBudget(p.task.Budget, p.task.Spent, time.Since(p.started)); !st.OK {
			e.audit(ctx, p.task, "task.budget", st.Reason, nil)
			return e.finish(ctx, p.task, domain.TaskDone, "stopped: "+st.Reason)
		}

		resp, prov, pname, err := e.chatWithFallback(ctx, p.task, p.providerName, p.provider, llm.Request{
			System:    p.systemPrompt(ctx),
			Messages:  p.messages,
			Tools:     plannerToolSpecs,
			MaxTokens: e.Cfg.LLM.MaxTokens,
		})
		p.provider, p.providerName = prov, pname
		if err != nil {
			e.audit(ctx, p.task, "llm.error", err.Error(), nil)
			return e.finish(ctx, p.task, domain.TaskFailed,
				"planner llm error: "+err.Error()+" — check the planner model host is reachable, or remove it from the LLM pool")
		}
		p.task.Spent.Turns++
		p.task.Spent.Tokens += resp.Usage.Total()
		_ = e.Store.UpdateTaskSpent(ctx, p.task.ID, p.task.Spent)

		p.messages = append(p.messages, llm.Message{Role: llm.RoleAssistant, Content: resp.Text, ToolCalls: resp.ToolCalls})

		if len(resp.ToolCalls) == 0 {
			if strings.TrimSpace(resp.Text) == "" {
				return e.finish(ctx, p.task, domain.TaskDone, "planner returned no action")
			}
			p.messages = append(p.messages, llm.Message{Role: llm.RoleUser,
				Content: "Dispatch a worker with assign_worker, or call finish when the goal is met."})
			continue
		}

		for _, tc := range resp.ToolCalls {
			switch tc.Name {
			case "finish":
				var in struct {
					Summary string `json:"summary"`
				}
				_ = json.Unmarshal(tc.Input, &in)
				e.audit(ctx, p.task, "task.complete", in.Summary, nil)
				return e.finish(ctx, p.task, domain.TaskDone, in.Summary)
			case "assign_worker":
				report := e.dispatchWorker(ctx, p, tc.Input)
				p.messages = append(p.messages, llm.Message{Role: llm.RoleTool, ToolCallID: tc.ID, Content: report})
			default:
				p.messages = append(p.messages, llm.Message{Role: llm.RoleTool, ToolCallID: tc.ID,
					Content: "unknown planner tool: " + tc.Name})
			}
		}
	}
}

// dispatchWorker builds a bounded worker for one assignment, runs it to its
// report, and returns a short result the planner can act on.
func (e *Engine) dispatchWorker(ctx context.Context, p *planner, input json.RawMessage) string {
	var in struct {
		Objective string   `json:"objective"`
		Surface   string   `json:"surface_label"`
		Agent     string   `json:"agent"`
		Skills    []string `json:"skills"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return "invalid assign_worker input: " + err.Error()
	}
	if strings.TrimSpace(in.Objective) == "" {
		return "assign_worker requires an objective"
	}
	enabled := p.enabled
	if len(in.Skills) > 0 {
		enabled = in.Skills
	}
	// Apply an agent profile, if one was named: its instructions shape the
	// worker's system prompt and its skills apply when none were given explicitly.
	var profileInstr, profileName string
	if strings.TrimSpace(in.Agent) != "" {
		if prof, err := e.Store.GetAgentByName(ctx, in.Agent); err == nil && prof.Enabled {
			profileInstr = prof.Instructions
			profileName = prof.Name
			if len(in.Skills) == 0 && len(prof.Skills) > 0 {
				enabled = prof.Skills
			}
		}
	}
	// Mark the surface active while the worker is on it.
	if in.Surface != "" {
		if it, err := e.Store.AddCoverage(ctx, domain.CoverageItem{TaskID: p.task.ID, Label: in.Surface}); err == nil {
			_ = e.Store.SetCoverageStatus(ctx, it.ID, domain.CoverageActive, "")
		}
	}
	// Route the worker to a worker-role provider from the pool (falls back to the
	// planner's provider when there is no pool).
	wprov, wname, fb := p.provider, p.providerName, false
	if prov, name, isFb, err := e.providerFor(ctx, "worker", ""); err == nil && prov != nil {
		wprov, wname, fb = prov, name, isFb
	}
	if fb {
		e.audit(ctx, p.task, "llm.fallback", "no healthy worker profile; using "+wname, nil)
	}
	e.audit(ctx, p.task, "worker.dispatched", in.Objective,
		map[string]string{"surface": in.Surface, "agent": profileName, "model": wprov.Model()})

	w := &agent{
		eng:          e,
		task:         p.task,
		policy:       p.policy,
		provider:     wprov,
		providerName: wname,
		runner:       p.runner,
		started:      p.started,
		enabled:      enabled,
		worker:       true,
		objective:    in.Objective,
		toolCap:      e.workerCap(),
		profileName:  profileName,
		profileInstr: profileInstr,
	}
	summary, err := w.workerLoop(ctx)
	// Carry the worker's tool spend back to the shared task budget view.
	p.task = w.task
	if err != nil {
		return "worker error: " + err.Error()
	}
	if summary == "" {
		summary = "(worker returned no summary)"
	}
	e.audit(ctx, p.task, "worker.report", summary, map[string]string{"surface": in.Surface})
	return "WORKER REPORT (" + in.Surface + "): " + summary
}

func (e *Engine) workerCap() int {
	if e.Cfg.WorkerToolCalls > 0 {
		return e.Cfg.WorkerToolCalls
	}
	return 6
}

// workerLoop runs the agent as a bounded worker: it executes its assignment and
// returns a summary instead of finishing the whole task. It never hard-blocks.
func (a *agent) workerLoop(ctx context.Context) (string, error) {
	e := a.eng
	a.messages = []llm.Message{{Role: llm.RoleUser, Content: a.workerKickoff(ctx)}}

	for {
		if st := guard.CheckBudget(a.task.Budget, a.task.Spent, time.Since(a.started)); !st.OK {
			return "stopped (task budget): " + st.Reason, nil
		}
		resp, err := a.provider.Chat(ctx, llm.Request{
			System:    a.workerSystemPrompt(ctx),
			Messages:  a.messages,
			Tools:     workerToolSpecs,
			MaxTokens: e.Cfg.LLM.MaxTokens,
		})
		if err != nil {
			e.reportLLM(a.providerName, false)
			return "", err
		}
		e.reportLLM(a.providerName, true)
		a.task.Spent.Turns++
		a.task.Spent.Tokens += resp.Usage.Total()
		_ = e.Store.UpdateTaskSpent(ctx, a.task.ID, a.task.Spent)

		a.messages = append(a.messages, llm.Message{Role: llm.RoleAssistant, Content: resp.Text, ToolCalls: resp.ToolCalls})

		if len(resp.ToolCalls) == 0 {
			// No action: treat prose as the report.
			return strings.TrimSpace(resp.Text), nil
		}
		for _, tc := range resp.ToolCalls {
			if tc.Name == "complete" {
				var in struct {
					Summary string `json:"summary"`
				}
				_ = json.Unmarshal(tc.Input, &in)
				return in.Summary, nil
			}
			result, _ := a.dispatch(ctx, tc)
			a.messages = append(a.messages, llm.Message{Role: llm.RoleTool, ToolCallID: tc.ID, Content: result})
		}
	}
}

// planner holds the per-run state of the planner loop.
type planner struct {
	eng          *Engine
	task         domain.Task
	policy       *scope.Policy
	provider     llm.Provider
	providerName string
	runner       sandbox.Runner
	started      time.Time
	enabled      []string
	messages     []llm.Message
}
