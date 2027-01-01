package engine

import (
	"reflect"
	"testing"
)

func TestNormalizeArgv(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"already split", []string{"nmap", "-sV", "h"}, []string{"nmap", "-sV", "h"}},
		{"single program", []string{"nmap"}, []string{"nmap"}},
		{"command string", []string{"nmap -sV host"}, []string{"nmap", "-sV", "host"}},
		{"stringified simple", []string{"[nmap, -sV, 10.0.0.1]"}, []string{"nmap", "-sV", "10.0.0.1"}},
		// the reported bug: bash -c with a comma/bracket-containing script kept whole
		{"stringified bash -c", []string{"[bash, -c, hosts=(a.com b.com); for h in \"${hosts[@]}\"; do curl -sS \"http://$h/\"; done]"},
			[]string{"bash", "-c", "hosts=(a.com b.com); for h in \"${hosts[@]}\"; do curl -sS \"http://$h/\"; done"}},
		// script quoted inside the array → unquoted
		{"stringified bash -c quoted", []string{"[bash, -c, \"id, whoami\"]"}, []string{"bash", "-c", "id, whoami"}},
	}
	for _, c := range cases {
		if got := normalizeArgv(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: normalizeArgv(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
}
