package tools

import (
	"os/exec"
	"sort"
)

// Installed describes a catalog tool's presence on the host. HUITZ runs natively
// on the operator's machine (e.g. Kali Linux) to reuse its pre-installed suite,
// so discovery is simply resolving each program on PATH.
type Installed struct {
	Tool
	// Present reports whether the executable was found on PATH.
	Present bool `json:"present"`
	// Path is the resolved absolute path when present.
	Path string `json:"path,omitempty"`
}

// lookPath is the resolver, overridable in tests.
var lookPath = exec.LookPath

// Discover resolves every catalog tool against PATH and returns their presence.
func Discover() []Installed {
	all := All()
	out := make([]Installed, 0, len(all))
	for _, t := range all {
		inst := Installed{Tool: t}
		if p, err := lookPath(t.Name); err == nil {
			inst.Present, inst.Path = true, p
		}
		out = append(out, inst)
	}
	return out
}

// Present reports whether a named executable resolves on PATH.
func Present(name string) bool {
	_, err := lookPath(name)
	return err == nil
}

// InstalledNames returns the names of catalog tools present on PATH, sorted.
func InstalledNames() []string {
	var names []string
	for _, i := range Discover() {
		if i.Present {
			names = append(names, i.Name)
		}
	}
	sort.Strings(names)
	return names
}

// Coverage summarizes discovery: how many catalog tools are installed, and the
// names of those missing, grouped for a readable report.
type Coverage struct {
	Total     int      `json:"total"`
	Installed int      `json:"installed"`
	Missing   []string `json:"missing"`
}

// Survey computes coverage over the catalog.
func Survey() Coverage {
	c := Coverage{}
	for _, i := range Discover() {
		c.Total++
		if i.Present {
			c.Installed++
		} else {
			c.Missing = append(c.Missing, i.Name)
		}
	}
	sort.Strings(c.Missing)
	return c
}

// IsInstalled reports whether a single program resolves on PATH.
func IsInstalled(name string) bool {
	_, err := lookPath(name)
	return err == nil
}
