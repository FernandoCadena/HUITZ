---
name: bb-osint
description: "OSINT gathering workflow (ported from HexStrike AI): domain, social-media, email and technology intelligence on an authorized target. Invoke early to widen the surface with passive data. Most sources are third parties — reachable only if allowed as recon hosts; stay passive and in scope."
phase: recon
offensive: true
tags: [bugbounty, osint, recon, passive]
---

# OSINT gathering

Passive intelligence on the authorized target. Third-party sources (crt.sh, HIBP,
shodan…) are reachable only via the recon-hosts allowlist; do not send the
target's data anywhere not permitted, and never attack the OSINT sources.

## Domain intelligence
```bash
whois example.com
dnsrecon -d example.com
# Certificate transparency (subdomains): crt.sh is an allowed recon source
curl -s 'https://crt.sh/?q=%25.example.com&output=json'
```

## Technology intelligence
```bash
whatweb https://example.com          # local
# wappalyzer / builtwith equivalents; shodan if an API key is configured
# shodan host-search 'hostname:example.com'
```

## Email & people intelligence (passive, scope-aware)
- theharvester for emails/hosts from public sources.
- Breach exposure: haveibeenpwned (domain) — note findings, do not test creds
  outside scope.
- Usernames: sherlock / social-analyzer for the target org's public handles.

## Discipline
- Passive only here: collect, correlate, record_conclusion the solid facts
  (netblocks, emails, tech, leaked creds to validate later IN scope).
- Anything that touches the target host belongs in `bb-recon`, not here.

Credit: workflow design adapted from HexStrike AI (MIT); see this folder's NOTICE.
