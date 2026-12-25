// Package brand centralizes HUITZ's identity so the CLI, the API and any
// future surface present one consistent name, tagline and palette.
package brand

// Identity.
const (
	Name       = "HUITZ"
	Descriptor = "Connected Intelligence"
	Tagline    = "AI Security Platform — pentesting ofensivo autónomo, encadenado por IA."
)

// Palette holds the brand colors as hex strings (no leading '#').
var Palette = struct {
	Obsidian string // base, depth, control
	Jade     string // Electric Jade — technology, AI, execution
	Gold     string // legacy accent (kept for the report)
	Smoke    string // Titanium — balance, interface, legibility
	Ivory    string // light surface / text
}{
	Obsidian: "101318",
	Jade:     "00C9A7",
	Gold:     "F5C542",
	Smoke:    "B9C0C9",
	Ivory:    "F5F5F0",
}

// ANSI truecolor helpers for the terminal banner.
const (
	ansiReset = "\x1b[0m"
	ansiJade  = "\x1b[38;2;0;214;163m"
	ansiGold  = "\x1b[38;2;245;197;66m"
	ansiSmoke = "\x1b[38;2;138;147;161m"
)

// hummingbird is a compact ASCII colibrí, a nod to the Aztec hummingbird mark.
const hummingbird = `    \,
   (o>    `

// Banner returns the startup banner. When color is false it emits plain text
// (for non-TTY logs); otherwise it tints the mark in the brand colors.
func Banner(version string, color bool) string {
	j, g, s, r := ansiJade, ansiGold, ansiSmoke, ansiReset
	if !color {
		j, g, s, r = "", "", "", ""
	}
	return j + `  _  _ _   _ ___ _____ ____` + r + `
` + j + ` | || | | | |_ _|_   _|_  /` + r + `
` + j + ` | __ | |_| || |  | |  / / ` + r + g + `  ` + Name + r + ` · ` + Descriptor + `
` + j + ` |_||_|\___/|___| |_| /___|` + r + s + `  ` + Tagline + r + `
` + s + `  ` + hummingbird + `  v` + version + r + "\n"
}
