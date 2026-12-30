package engine

import (
	"strings"
	"testing"
)

func TestEnsureFuzzCalibration(t *testing.T) {
	// plain FUZZ run → -ac injected
	got, note := ensureFuzzCalibration([]string{"ffuf", "-u", "https://x/FUZZ", "-w", "/w.txt", "-mc", "all"})
	if note == "" || got[len(got)-1] != "-ac" {
		t.Fatalf("expected -ac injected, got %v (note=%q)", got, note)
	}
	// already has -ac → untouched
	if _, note := ensureFuzzCalibration([]string{"ffuf", "-u", "https://x/FUZZ", "-ac"}); note != "" {
		t.Fatalf("should not re-add -ac")
	}
	// already filters by size → untouched
	if _, note := ensureFuzzCalibration([]string{"ffuf", "-u", "https://x/FUZZ", "-fs", "1234"}); note != "" {
		t.Fatalf("should respect -fs")
	}
	// not ffuf → untouched
	if _, note := ensureFuzzCalibration([]string{"gobuster", "dir", "-u", "https://x"}); note != "" {
		t.Fatalf("only ffuf")
	}
	// ffuf without FUZZ (e.g. -request mode) → untouched
	if _, note := ensureFuzzCalibration([]string{"ffuf", "-w", "/w.txt"}); note != "" {
		t.Fatalf("no FUZZ, no change")
	}
}

func TestArgvTargetHost(t *testing.T) {
	cases := map[string]string{
		"ffuf -u https://api.example.com/FUZZ -w /w.txt": "api.example.com",
		"nmap -sV -Pn 10.0.0.5":                          "10.0.0.5",
		"whatweb example.com":                            "example.com",
		"gobuster dir -w /usr/share/common.txt":          "", // only a wordlist path
		"nikto -host http://site.test:8080/":             "site.test",
	}
	for argv, want := range cases {
		if got := argvTargetHost(splitArgs(argv)); got != want {
			t.Errorf("argvTargetHost(%q) = %q, want %q", argv, got, want)
		}
	}
}

func splitArgs(s string) []string { return strings.Fields(s) }
