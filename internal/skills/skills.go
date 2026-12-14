// Package skills loads independent "skill" bundles: self-contained playbooks
// that extend the planner with a named technique (subdomain enumeration, SQLi
// testing, ...). A skill is a Markdown file with a small frontmatter header and
// a body of instructions. Skills live in a directory the operator controls and
// can be enabled per task, so the engine's repertoire grows without code
// changes. Loading a skill only adds guidance and declares which catalog tools
// it expects; it never widens the guardrails on its own.
package skills

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Skill is one loadable playbook.
type Skill struct {
	// ID is a stable slug (defaults to the file name without extension).
	ID string `json:"id"`
	// Name is the human title.
	Name string `json:"name"`
	// Description is a one-line summary used when offering the skill.
	Description string `json:"description"`
	// Phase hints where it applies (recon, scan, web, ...).
	Phase string `json:"phase,omitempty"`
	// Tools names the catalog tools the skill expects to use.
	Tools []string `json:"tools,omitempty"`
	// Tags aid discovery/filtering.
	Tags []string `json:"tags,omitempty"`
	// Offensive marks skills that drive intrusive tooling; the engine surfaces
	// this so an operator knows approvals are likely.
	Offensive bool `json:"offensive"`
	// Body is the Markdown procedure injected into the planner prompt.
	Body string `json:"body"`
	// Source is the file the skill was loaded from (empty for built-ins).
	Source string `json:"source,omitempty"`
}

// Registry holds loaded skills, keyed by ID.
type Registry struct {
	byID map[string]Skill
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{byID: map[string]Skill{}} }

// Add inserts or replaces a skill. A later load (e.g. operator dir) overrides a
// built-in with the same ID, which is how skills load "independently".
func (r *Registry) Add(s Skill) {
	if s.ID == "" {
		return
	}
	r.byID[s.ID] = s
}

// Get returns a skill by ID.
func (r *Registry) Get(id string) (Skill, bool) {
	s, ok := r.byID[id]
	return s, ok
}

// List returns all skills sorted by ID.
func (r *Registry) List() []Skill {
	out := make([]Skill, 0, len(r.byID))
	for _, s := range r.byID {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Select returns the subset of skills with the given IDs, preserving request
// order and skipping unknown IDs (reported via the second return).
func (r *Registry) Select(ids []string) ([]Skill, []string) {
	var out []Skill
	var missing []string
	for _, id := range ids {
		if s, ok := r.byID[id]; ok {
			out = append(out, s)
		} else {
			missing = append(missing, id)
		}
	}
	return out, missing
}

// LoadDir walks dir recursively and loads every Markdown file as a skill. It
// understands both HUITZ's own frontmatter and the Claude "SKILL.md" format
// (name + description frontmatter), so an external skill library (e.g.
// claude-red) can be vendored in and loaded unchanged. A directory that does
// not exist is not an error (operators may run without custom skills). Files
// named NOTICE.md / LICENSE(.md) and anything without frontmatter and without a
// SKILL.md name are skipped.
func (r *Registry) LoadDir(dir string) error {
	root := filepath.Clean(dir)
	if _, err := os.Stat(root); os.IsNotExist(err) {
		return nil
	}
	return filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.EqualFold(filepath.Ext(d.Name()), ".md") {
			return nil
		}
		base := d.Name()
		if strings.EqualFold(base, "NOTICE.md") || strings.EqualFold(base, "LICENSE.md") || strings.EqualFold(base, "LICENSE") || strings.EqualFold(base, "README.md") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read skill %s: %w", path, err)
		}
		s, err := Parse(string(data))
		if err != nil {
			return fmt.Errorf("parse skill %s: %w", path, err)
		}
		folder := filepath.Base(filepath.Dir(path))
		isSkillFile := strings.EqualFold(strings.TrimSuffix(base, filepath.Ext(base)), "skill")
		// A markdown file is a skill only if it is a SKILL.md, or it carries
		// identifying frontmatter (name/description). This keeps vendored skill
		// packs' companion docs — references/, reference.md, wordlists, examples —
		// out of the registry instead of loading them as empty skills.
		if !isSkillFile && s.Name == "" && s.Description == "" {
			return nil
		}
		// For a SKILL.md the folder names the skill; otherwise the file does.
		if s.ID == "" {
			if isSkillFile {
				s.ID = folder
			} else {
				s.ID = strings.TrimSuffix(base, filepath.Ext(base))
			}
		}
		if s.ID == "" {
			return nil // nothing to key on; skip
		}
		// Derive a category tag from the path segment above the skill folder,
		// relative to root (e.g. skills/claude-red/web/offensive-sqli -> "web").
		if rel, rerr := filepath.Rel(root, path); rerr == nil {
			parts := strings.Split(filepath.ToSlash(rel), "/")
			if len(parts) >= 3 {
				cat := parts[len(parts)-3]
				s.Tags = appendUnique(s.Tags, cat)
				if s.Phase == "" {
					s.Phase = cat
				}
			}
		}
		// Skills prefixed "offensive-" (the claude-red convention) drive
		// intrusive tooling; flag so the engine surfaces that approvals are
		// likely. This never relaxes a guardrail.
		if strings.HasPrefix(strings.ToLower(s.ID), "offensive-") {
			s.Offensive = true
		}
		s.Source = path
		r.Add(s)
		return nil
	})
}

func appendUnique(xs []string, v string) []string {
	for _, x := range xs {
		if strings.EqualFold(x, v) {
			return xs
		}
	}
	return append(xs, v)
}

// Parse reads a skill from Markdown with an optional frontmatter block
// delimited by lines of "---". Frontmatter is simple "key: value" pairs; list
// values (tools, tags) are comma-separated.
func Parse(text string) (Skill, error) {
	var s Skill
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	i := 0
	if i < len(lines) && strings.TrimSpace(lines[i]) == "---" {
		i++
		for ; i < len(lines); i++ {
			if strings.TrimSpace(lines[i]) == "---" {
				i++
				break
			}
			key, val, ok := strings.Cut(lines[i], ":")
			if !ok {
				continue
			}
			key = strings.TrimSpace(strings.ToLower(key))
			val = unquote(strings.TrimSpace(val))
			switch key {
			case "id":
				s.ID = val
			case "name":
				s.Name = val
			case "description", "desc":
				s.Description = val
			case "phase":
				s.Phase = val
			case "tools":
				s.Tools = splitList(val)
			case "tags":
				s.Tags = splitList(val)
			case "offensive":
				s.Offensive = isTrue(val)
			}
		}
	}
	s.Body = strings.TrimSpace(strings.Join(lines[i:], "\n"))
	if s.Name == "" {
		s.Name = s.ID
	}
	return s, nil
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// unquote strips a single matched pair of surrounding single or double quotes.
func unquote(v string) string {
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			return v[1 : len(v)-1]
		}
	}
	return v
}

func isTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
