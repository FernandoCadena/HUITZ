---
name: bb-recon-workflow
description: "Bug-bounty reconnaissance workflow (ported from HexStrike AI): four phases — subdomain discovery, HTTP service discovery, content discovery, parameter discovery — with the tool sequence for each. Invoke at the start of a wide web engagement to map the attack surface before hunting vulns."
phase: recon
offensive: true
tags: [bugbounty, recon, subdomain, content-discovery, parameters]
---

# Bug-bounty reconnaissance workflow

Map the surface in four phases. Pass the bare registrable domain to enumeration
tools; stay in the authorized scope (wildcards cover subdomains). Record what you
confirm with record_conclusion (hosts, tech, endpoints) so later phases build on it.

## Phase 1 — Subdomain discovery
```bash
subfinder -d example.com -silent
amass enum -d example.com
# assetfinder example.com   (if installed)
```
Collect unique subdomains. Record live ones as assets.

## Phase 2 — HTTP service discovery
```bash
# feed the subdomain list; probe + fingerprint
httpx -l subs.txt -probe -td -sc -title
nuclei -l live.txt -tags tech -severity info   # technology/version fingerprint
```
record_conclusion each confirmed tech/version (feeds the fingerprint-before-exploit gate).

## Phase 3 — Content discovery
```bash
katana -u https://host -d 3 -jc            # crawl, incl. JS
gau --subs example.com                      # historical URLs
waybackurls example.com
# ffuf/feroxbuster with a real wordlist for dirs
ffuf -w /usr/share/seclists/Discovery/Web-Content/common.txt -u https://host/FUZZ
```
Pull endpoints and JS files; note interesting paths on the coverage frontier.

## Phase 4 — Parameter discovery
```bash
paramspider -d example.com
arjun -u https://host/endpoint -m GET,POST
# x8 -u https://host/endpoint -X GET   (if installed)
```
Record discovered parameters — they are the inputs the vuln-hunting phase tests.

## Then
advance_phase to vuln-analysis and run `bb-vuln-hunting`, aiming at the endpoints
and parameters found here. Skip tools not installed (doctor) — do not invent them.

Credit: workflow design adapted from HexStrike AI (MIT); see this folder's NOTICE.
