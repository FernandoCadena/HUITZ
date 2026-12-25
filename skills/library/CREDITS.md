# Skill library — credits & provenance

All of HUITZ's skills live here, in one generic library. Each skill is a
self-contained `SKILL.md` playbook (plus any helper scripts / references in its
folder). Skills are **guidance only**: they never relax a guardrail — execution
still passes through scope, guard, sandbox, budget and audit.

They come from three sources. Per-skill attribution lines inside individual
`SKILL.md` files (where the upstream author added them) are preserved as-is.

## 1. HUITZ built-ins — © HUITZ, AGPL-3.0

- subdomain-enum
- web-quick-triage

## 2. claude-red — MIT

Source: https://github.com/SnailSploit/claude-red
License: MIT — full text in [`LICENSE-MIT.claude-red`](LICENSE-MIT.claude-red).
These are the `offensive-*` playbooks (organized here by category folder).

- offensive-active-directory
- offensive-advanced-redteam
- offensive-ai-security
- offensive-anti-forensics
- offensive-api-abuse
- offensive-api-security
- offensive-basic-exploitation
- offensive-bluetooth-ble
- offensive-bluetooth-classic
- offensive-bug-identification
- offensive-business-logic
- offensive-c2-frameworks
- offensive-cicd-pipeline
- offensive-cicd-secrets
- offensive-cloud
- offensive-container-escape
- offensive-crash-analysis
- offensive-crypto-attacks
- offensive-data-exfiltration
- offensive-deauth-disassoc
- offensive-dependency-confusion
- offensive-deserialization
- offensive-edr-evasion
- offensive-evil-twin
- offensive-exploit-dev-course
- offensive-exploit-development
- offensive-fast-checking
- offensive-file-upload
- offensive-fuzzing
- offensive-fuzzing-course
- offensive-graphql
- offensive-idor
- offensive-initial-access
- offensive-iot
- offensive-jwt
- offensive-k8s-attacks
- offensive-keylogger-arch
- offensive-krack-fragattacks
- offensive-lateral-movement
- offensive-linux-privesc
- offensive-lorawan-sub-ghz
- offensive-mitigations
- offensive-mobile
- offensive-netexec
- offensive-network-attacks
- offensive-oauth
- offensive-open-redirect
- offensive-osint
- offensive-osint-methodology
- offensive-parameter-pollution
- offensive-persistence
- offensive-phishing
- offensive-race-condition
- offensive-rce
- offensive-reporting
- offensive-request-smuggling
- offensive-shellcode
- offensive-social-engineering
- offensive-sqli
- offensive-ssrf
- offensive-ssti
- offensive-supply-chain
- offensive-tls-attacks
- offensive-toctou
- offensive-vuln-classes
- offensive-waf-bypass
- offensive-wifi
- offensive-wifi-recon
- offensive-windows-boundaries
- offensive-windows-mitigations
- offensive-windows-privesc
- offensive-wpa-enterprise
- offensive-wpa2-psk
- offensive-wpa3-sae
- offensive-wps
- offensive-xss
- offensive-xxe
- offensive-z-wave
- offensive-zigbee-thread-matter

## 3. ARTEX — AGPL-3.0

Source: https://github.com/BaaRai/ARTEX
License: GNU AGPL-3.0 — full text in [`LICENSE-AGPL-3.0.artex`](LICENSE-AGPL-3.0.artex).
Several ARTEX playbooks are themselves adapted from third parties (e.g.
`zhaoxuya520/reverse-skill`, MIT); those inner attributions remain inside each
`SKILL.md`.

- api-recon
- api-security
- bbot-recon
- codeaudit
- edr-bypass-re
- finding-evidence
- ghidra
- gsc-sast
- nuclei-scan
- patch-diff
- playwright-cli
- rea
- scopesentry
- third-party-code-review

---

See [`LICENSE`](LICENSE) in this folder for how these licenses combine.

## ARTEX Arsenal Kit (MIT)

29 methodology playbooks under `arsenal-kit/` are vendored from the ARTEX Arsenal
Kit by Joas A Santos — https://github.com/JoasASantos/artex-arsenal-kit — under
the MIT License (`arsenal-kit/LICENSE-MIT.artex-arsenal-kit`). Only each skill's
SKILL.md is included. See `arsenal-kit/NOTICE.md`.

## TALOS knowledge base — PolyForm Noncommercial 1.0.0

Source: https://github.com/axelrdz-4766/TALOS
License: PolyForm Noncommercial 1.0.0 — full text in `talos-kb/LICENSE`; see
`talos-kb/NOTICE.md`. **Non-commercial use only**; remove `talos-kb/` for a
commercial build.

- talos-kb/metodologia.md (fact-vs-intent protocol, evidence by effect)
- talos-kb/herramientas.md (tool inventory)
- talos-kb/boards/BOARD-privesc-linux.md, BOARD-privesc-windows.md
- talos-kb/playbooks/freepbx.md, printer-stack.md

HUITZ also ships original, AGPL-3.0 skills inspired by TALOS's structure
(no text copied): capability-matrix, privesc-linux, privesc-windows.

## HexStrike AI bug-bounty workflows — MIT

Source: https://github.com/0x4m4/hexstrike-ai (MIT; see
`bugbounty-workflows/LICENSE-MIT.hexstrike` + NOTICE.md). Only the workflow phase/
tool sequences are adapted into HUITZ skills (scope/gates/evidence are HUITZ's):
bb-recon-workflow, bb-vuln-hunting, bb-business-logic, bb-osint, bb-file-upload, ctf-workflow, cloud-workflow, tool-parameters.
