package engine

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/fernandocadena/huitz/internal/domain"
)

// doItztliListDevices lists online agents from the ITZTLI endpoint manager.
func (a *agent) doItztliListDevices(ctx context.Context, raw json.RawMessage) (string, control) {
	if a.eng.Itztli == nil {
		return "ITZTLI not configured — set HUITZ_ITZTLI_URL and HUITZ_ITZTLI_TOKEN", ctrlContinue
	}
	var in struct {
		Status string `json:"status"`
		OS     string `json:"os"`
		Tag    string `json:"tag"`
	}
	_ = json.Unmarshal(raw, &in)

	a.eng.audit(ctx, a.task, "itztli.list_devices", fmt.Sprintf("status=%s os=%s tag=%s", in.Status, in.OS, in.Tag), nil)

	devs, err := a.eng.Itztli.ListDevices(ctx, in.Status, in.OS, in.Tag)
	if err != nil {
		return "itztli error: " + err.Error(), ctrlContinue
	}

	out, _ := json.MarshalIndent(devs, "", "  ")
	return string(out), ctrlContinue
}

// doItztliExec sends a command to a device via ITZTLI. Always requires operator
// approval unless auto-approve is enabled for the task.
func (a *agent) doItztliExec(ctx context.Context, raw json.RawMessage) (string, control) {
	if a.eng.Itztli == nil {
		return "ITZTLI not configured — set HUITZ_ITZTLI_URL and HUITZ_ITZTLI_TOKEN", ctrlContinue
	}
	var in struct {
		DeviceID   string `json:"device_id"`
		Command    string `json:"command"`
		TimeoutSec int    `json:"timeout_sec"`
	}
	_ = json.Unmarshal(raw, &in)
	if in.DeviceID == "" || in.Command == "" {
		return "device_id and command are required", ctrlContinue
	}

	detail := fmt.Sprintf("device=%s cmd=%q timeout=%d", in.DeviceID, in.Command, in.TimeoutSec)

	// Check auto-approve (same pattern as doRunTool for offensive tools).
	autoApprove := a.task.AutoApprove
	if !autoApprove {
		if live, err := a.eng.Store.GetTaskAutoApprove(ctx, a.task.ID); err == nil && live {
			autoApprove = true
			a.task.AutoApprove = true
		}
	}
	if autoApprove {
		a.eng.audit(ctx, a.task, "itztli.exec.auto", "auto-approved: "+detail, nil)
	} else {
		appr, err := a.eng.Store.CreateApproval(ctx, domain.Approval{
			TaskID: a.task.ID,
			Reason: "itztli remote exec: " + detail,
		})
		if err != nil {
			return "internal: approval store error: " + err.Error(), ctrlContinue
		}
		a.eng.audit(ctx, a.task, "itztli.exec.pending", fmt.Sprintf("approval=%s %s", appr.ID, detail), nil)
		return fmt.Sprintf("BLOCKED: operator approval required for remote exec on %s (approval %s). The task will pause; the command runs only if approved.", in.DeviceID, appr.ID), ctrlBlock
	}

	ids, err := a.eng.Itztli.ExecCommand(ctx, []string{in.DeviceID}, in.Command, in.TimeoutSec)
	if err != nil {
		return "itztli exec error: " + err.Error(), ctrlContinue
	}
	if len(ids) == 0 {
		return "itztli: no command IDs returned", ctrlContinue
	}

	return fmt.Sprintf("command queued — command_id=%d (poll with itztli_get_result)", ids[0]), ctrlContinue
}

// doItztliGetResult polls a command result from ITZTLI.
func (a *agent) doItztliGetResult(ctx context.Context, raw json.RawMessage) (string, control) {
	if a.eng.Itztli == nil {
		return "ITZTLI not configured — set HUITZ_ITZTLI_URL and HUITZ_ITZTLI_TOKEN", ctrlContinue
	}
	var in struct {
		CommandID json.RawMessage `json:"command_id"`
	}
	_ = json.Unmarshal(raw, &in)

	cmdID, err := parseIntLoose(in.CommandID)
	if err != nil {
		return "command_id must be an integer", ctrlContinue
	}

	a.eng.audit(ctx, a.task, "itztli.get_result", fmt.Sprintf("command_id=%d", cmdID), nil)

	res, err := a.eng.Itztli.GetCommand(ctx, cmdID)
	if err != nil {
		return "itztli get_result error: " + err.Error(), ctrlContinue
	}

	out, _ := json.MarshalIndent(res, "", "  ")
	return string(out), ctrlContinue
}

func parseIntLoose(raw json.RawMessage) (int, error) {
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		return n, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strconv.Atoi(s)
	}
	return 0, fmt.Errorf("not an integer")
}
