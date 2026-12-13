package skills

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseHuitzFrontmatter(t *testing.T) {
	s, err := Parse("---\nid: x\nname: X Skill\ntools: a, b ,c\noffensive: true\n---\n# Body\ndo things")
	if err != nil {
		t.Fatal(err)
	}
	if s.ID != "x" || s.Name != "X Skill" || len(s.Tools) != 3 || !s.Offensive {
		t.Fatalf("bad parse: %+v", s)
	}
	if s.Body != "# Body\ndo things" {
		t.Fatalf("bad body: %q", s.Body)
	}
}

func TestParseClaudeSkillFormat(t *testing.T) {
	// claude-red SKILL.md: name + quoted description, no id.
	s, err := Parse("---\nname: offensive-sqli\ndescription: \"SQLi testing: covers blind, UNION.\"\n---\n# Methodology\n")
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "offensive-sqli" {
		t.Fatalf("name: %q", s.Name)
	}
	if s.Description != "SQLi testing: covers blind, UNION." {
		t.Fatalf("description not unquoted / lost colon: %q", s.Description)
	}
}

func TestLoadDirRecursiveClaudeRed(t *testing.T) {
	dir := t.TempDir()
	// Simulate skills/claude-red/web/offensive-sqli/SKILL.md
	skillDir := filepath.Join(dir, "claude-red", "web", "offensive-sqli")
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	content := "---\nname: offensive-sqli\ndescription: \"SQLi methodology\"\n---\n# SQLi\n"
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	// Vendored license/notice must be ignored.
	_ = os.WriteFile(filepath.Join(dir, "claude-red", "NOTICE.md"), []byte("notice"), 0o644)

	r := NewRegistry()
	if err := r.LoadDir(dir); err != nil {
		t.Fatal(err)
	}
	s, ok := r.Get("offensive-sqli")
	if !ok {
		t.Fatalf("skill not loaded; have %d skills", len(r.List()))
	}
	if !s.Offensive {
		t.Error("offensive- prefix should mark skill offensive")
	}
	if s.Phase != "web" {
		t.Errorf("category/phase should derive to 'web', got %q", s.Phase)
	}
}

func TestLoadDirMissingIsNoError(t *testing.T) {
	r := NewRegistry()
	if err := r.LoadDir(filepath.Join(t.TempDir(), "does-not-exist")); err != nil {
		t.Fatalf("missing dir should be fine: %v", err)
	}
}
