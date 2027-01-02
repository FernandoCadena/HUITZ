// Package itztli provides a thin REST client for an ITZTLI endpoint manager.
// It wraps only the device-list, command-exec and command-result endpoints that
// HUITZ needs for post-exploitation. Deploy/exec of the agent binary stays
// behind operator approval; once a session exists the engine uses it as a
// command channel under scope/guard/evidence.
package itztli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Client talks to the ITZTLI REST API.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// Device is the subset of fields HUITZ consumes from GET /api/devices.
type Device struct {
	ID       string   `json:"id"`
	Hostname string   `json:"hostname"`
	OS       string   `json:"os"`
	Arch     string   `json:"arch"`
	Status   string   `json:"status"`
	IP       string   `json:"ip"`
	Tags     []string `json:"tags"`
}

// CmdResult is the response from GET /api/commands/{id}.
type CmdResult struct {
	ID         int    `json:"id"`
	DeviceID   string `json:"device_id"`
	Command    string `json:"command"`
	Status     string `json:"status"`
	ExitCode   *int   `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Error      string `json:"error"`
	TimedOut   bool   `json:"timed_out"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at"`
}

// New creates a client. baseURL is e.g. "https://mdm.lab:8443". token is
// an itz_ API token. tlsPin is an optional SHA-256 SPKI pin; insecure skips
// TLS verification entirely (lab use only).
func New(baseURL, token, tlsPin string, insecure bool) *Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: insecure,
		},
	}
	if tlsPin != "" {
		pinBytes, _ := hex.DecodeString(strings.ReplaceAll(tlsPin, ":", ""))
		tr.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
			for _, cert := range cs.PeerCertificates {
				h := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
				if bytes.Equal(h[:], pinBytes) {
					return nil
				}
			}
			return fmt.Errorf("itztli: TLS pin mismatch (expected %s)", tlsPin)
		}
	}
	return &Client{
		base:  strings.TrimRight(baseURL, "/"),
		token: token,
		http: &http.Client{
			Transport: tr,
			Timeout:   30 * time.Second,
		},
	}
}

// ListDevices returns online devices, optionally filtered.
func (c *Client) ListDevices(ctx context.Context, status, os, tag string) ([]Device, error) {
	q := ""
	parts := []string{}
	if status != "" {
		parts = append(parts, "status="+status)
	}
	if os != "" {
		parts = append(parts, "os="+os)
	}
	if tag != "" {
		parts = append(parts, "tag="+tag)
	}
	if len(parts) > 0 {
		q = "?" + strings.Join(parts, "&")
	}
	body, err := c.get(ctx, "/api/devices"+q)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Devices []Device `json:"devices"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		var arr []Device
		if e2 := json.Unmarshal(body, &arr); e2 == nil {
			return arr, nil
		}
		return nil, fmt.Errorf("itztli: decode devices: %w", err)
	}
	return resp.Devices, nil
}

// ExecCommand sends a command to one or more devices and returns the command IDs.
func (c *Client) ExecCommand(ctx context.Context, deviceIDs []string, command string, timeoutSec int) ([]int, error) {
	if timeoutSec <= 0 {
		timeoutSec = 300
	}
	payload := map[string]any{
		"device_ids":  deviceIDs,
		"command":     command,
		"timeout_sec": timeoutSec,
	}
	body, err := c.post(ctx, "/api/commands", payload)
	if err != nil {
		return nil, err
	}
	var resp struct {
		IDs []int `json:"ids"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return nil, fmt.Errorf("itztli: decode exec response: %w", err)
	}
	return resp.IDs, nil
}

// GetCommand polls a command result.
func (c *Client) GetCommand(ctx context.Context, cmdID int) (*CmdResult, error) {
	body, err := c.get(ctx, fmt.Sprintf("/api/commands/%d", cmdID))
	if err != nil {
		return nil, err
	}
	var r CmdResult
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("itztli: decode command %d: %w", cmdID, err)
	}
	return &r, nil
}

// WaitCommand polls until the command is terminal or ctx expires.
func (c *Client) WaitCommand(ctx context.Context, cmdID int, poll time.Duration) (*CmdResult, error) {
	if poll <= 0 {
		poll = 3 * time.Second
	}
	for {
		r, err := c.GetCommand(ctx, cmdID)
		if err != nil {
			return nil, err
		}
		switch r.Status {
		case "completed", "failed", "timeout", "cancelled", "lost":
			return r, nil
		}
		select {
		case <-ctx.Done():
			return r, ctx.Err()
		case <-time.After(poll):
		}
	}
}

func (c *Client) get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", c.base+path, nil)
	if err != nil {
		return nil, err
	}
	c.auth(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("itztli GET %s: %w", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("itztli GET %s: %d %s", path, resp.StatusCode, string(body))
	}
	return body, nil
}

func (c *Client) post(ctx context.Context, path string, payload any) ([]byte, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.base+path, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	c.auth(req)
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("itztli POST %s: %w", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("itztli POST %s: %d %s", path, resp.StatusCode, string(body))
	}
	return body, nil
}

func (c *Client) auth(req *http.Request) {
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
}
