# Bundled SAST analyzer — credits

HUITZ bundles `sast-audit`, a dependency-free static analyzer, under
`tools/sast-audit/`. HUITZ invokes it (via `internal/sast`) as a pre-pentest
static-analysis step and parses its JSON output.

- The scanner engine and rules are vendored as-is: `sast_audit.py`,
  `sast_rules.json`, `offsec_kb.json` (and this project's `README.md`).
- Its knowledge base (`offsec_kb.json`) is derived from
  **PayloadsAllTheThings** (MIT License) — https://github.com/swisskyrepo/PayloadsAllTheThings.

See the vendored `README.md` for the tool's own documentation and usage. HUITZ
does not claim authorship of the scanner; it is included for operator
convenience and runs read-only, with no network access.
