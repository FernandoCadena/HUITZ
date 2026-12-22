package sast

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestScanDetectsVulnerable runs the bundled analyzer over a planted vulnerable
// Python file and checks a finding comes back parsed. Skipped if python3 or the
// vendored tool is not present.
func TestScanDetectsVulnerable(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	toolDir := "../../tools/sast-audit"
	if _, err := os.Stat(filepath.Join(toolDir, "sast_audit.py")); err != nil {
		t.Skip("vendored sast tool not present")
	}

	dir := t.TempDir()
	// A classic command-injection sink the ruleset should flag.
	src := "import os\n" +
		"def handler(req):\n" +
		"    cmd = req.get('cmd')\n" +
		"    os.system('ping ' + cmd)\n"
	if err := os.WriteFile(filepath.Join(dir, "vuln.py"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}

	sc := Scanner{ToolDir: toolDir}
	if ok, why := sc.Available(); !ok {
		t.Skip("scanner unavailable: " + why)
	}
	rep, err := sc.Scan(context.Background(), dir, "low")
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if rep.Stats.Total == 0 || len(rep.Findings) == 0 {
		t.Fatalf("expected at least one finding, got %d", rep.Stats.Total)
	}
	f := rep.Findings[0]
	if f.File == "" || f.Line == 0 || f.Severity == "" {
		t.Fatalf("finding missing fields: %+v", f)
	}
}
