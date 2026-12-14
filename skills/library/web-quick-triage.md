---
id: web-quick-triage
name: Web Quick Triage
description: Fingerprint a web endpoint and run a non-destructive vulnerability pass.
phase: web
tools: whatweb, wafw00f, nuclei, katana
tags: web, triage
offensive: false
---
# Objective
Given a live HTTP endpoint, identify the technology stack and surface obvious,
template-detectable issues without intrusive exploitation.

# Procedure
1. Fingerprint with `whatweb`; detect edge protection with `wafw00f`.
2. Crawl shallow with `katana` to learn routes and parameters.
3. Run `nuclei` with safe templates; record each match as a proposed finding
   with the matched request/response as evidence.
4. Propose follow-up intents (e.g. parameter testing) rather than exploiting.

# Notes
- Keep rate low to respect the target noise budget.
- Exploitation (sqlmap, dalfox, ...) is a separate, approval-gated skill.
