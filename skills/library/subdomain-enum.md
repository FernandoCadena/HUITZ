---
id: subdomain-enum
name: Subdomain Enumeration
description: Discover subdomains of in-scope domains and probe which are live.
phase: recon
tools: subfinder, dnsx, httpx
tags: recon, attack-surface
offensive: false
---
# Objective
Expand the attack surface by enumerating subdomains of each in-scope apex domain,
then confirm which resolve and respond over HTTP(S).

# Procedure
1. For each in-scope apex domain, run passive discovery with `subfinder`.
2. Resolve candidates with `dnsx` and keep only those that resolve to in-scope
   addresses (the scope gate will reject anything else).
3. Probe live hosts with `httpx` to capture status, title and server header.
4. Write each confirmed subdomain back as a `domain` asset and each live URL as
   an `endpoint` asset, linking them to the apex.

# Notes
- Everything here is passive/low-impact and safe to run without approval.
- Do not brute-force; stay within discovered, resolving names.
