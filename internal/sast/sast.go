// Package sast runs HUITZ's bundled static analyzer (tools/sast-audit, a
// dependency-free Python scanner) over a source tree and parses its JSON output.
// It is used as a pre-pentest step: static findings (vulnerable sinks with file,
// line and CWE) inform and prioritize the dynamic engagement that follows.
package sast

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Finding is one static-analysis hit from the scanner.
type Finding struct {
	RuleID     string   `json:"rule_id"`
	Category   string   `json:"category"`
	CategoryID string   `json:"category_id"`
	CWE        []string `json:"cwe"`
	OWASP      string   `json:"owasp"`
	Severity   string   `json:"severity"`
	Confidence string   `json:"confidence"`
	Tainted    bool     `json:"tainted"`
	Message    string   `json:"message"`
	SafeFix    string   `json:"safe_pattern"`
	File       string   `json:"file"`
	Line       int      `json:"line"`
	Col        int      `json:"col"`
	Code       string   `json:"code"`
}

// Report is the scanner's JSON document.
type Report struct {
	Tool      string `json:"tool"`
	Generated string `json:"generated"`
	Stats     struct {
		Files int            `json:"files"`
		Rules int            `json:"rules"`
		Total int            `json:"total"`
		Sev   map[string]int `json:"sev"`
	} `json:"stats"`
	Findings []Finding `json:"findings"`
}

// Scanner runs the bundled analyzer. ToolDir holds sast_audit.py and its JSON
// data; Python is the interpreter (default "python3").
type Scanner struct {
	ToolDir string
	Python  string
}

// Available reports whether the scanner can run: Python present and the tool
// script found.
func (s Scanner) Available() (bool, string) {
	py := s.python()
	if _, err := exec.LookPath(py); err != nil {
		return false, "python interpreter not found (" + py + ")"
	}
	if _, err := os.Stat(filepath.Join(s.ToolDir, "sast_audit.py")); err != nil {
		return false, "sast_audit.py not found in " + s.ToolDir
	}
	return true, ""
}

func (s Scanner) python() string {
	if strings.TrimSpace(s.Python) != "" {
		return s.Python
	}
	return "python3"
}

// Scan statically analyzes dir and returns the parsed report. minSeverity is one
// of info|low|medium|high|critical (empty => medium). The scan is read-only and
// makes no network calls. A non-empty report with a non-zero scanner exit (it
// exits 1 when findings exist) is NOT an error.
func (s Scanner) Scan(ctx context.Context, dir, minSeverity string) (Report, error) {
	var rep Report
	if ok, why := s.Available(); !ok {
		return rep, fmt.Errorf("sast unavailable: %s", why)
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return rep, fmt.Errorf("source directory not found: %s", dir)
	}
	if minSeverity == "" {
		minSeverity = "medium"
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.python(),
		filepath.Join(s.ToolDir, "sast_audit.py"), dir,
		"--format", "json",
		"--min-severity", minSeverity,
		"--kb", filepath.Join(s.ToolDir, "offsec_kb.json"),
		"--rules", filepath.Join(s.ToolDir, "sast_rules.json"),
	)
	out, err := cmd.Output()
	if len(out) == 0 {
		if err != nil {
			return rep, fmt.Errorf("sast scan failed: %w", err)
		}
		return rep, nil
	}
	if jerr := json.Unmarshal(out, &rep); jerr != nil {
		return rep, fmt.Errorf("could not parse sast output: %w", jerr)
	}
	return rep, nil
}
