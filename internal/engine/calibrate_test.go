package engine

import "testing"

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
