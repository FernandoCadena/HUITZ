---
name: tool-parameters
description: "Optimal flags per tool and context (adapted from HexStrike AI's parameter intelligence): how to parameterize nmap/rustscan/masscan, gobuster/ffuf/feroxbuster, nuclei, sqlmap, hydra by target type (web/network/API), detected tech stack (PHP/.NET/Java/WordPress), and pace (stealth vs aggressive). Invoke when choosing flags for a tool so you run it right the first time."
phase: scan
offensive: true
tags: [parameters, flags, tuning, nmap, ffuf, nuclei, sqlmap]
---

# Tool parameter intelligence — the right flags, first time

Pick flags from the target type, the fingerprinted tech, and the pace. Default to
a moderate pace; use **stealth** when OpSec matters, **aggressive** only when the
engagement allows noise. On this host nmap is usually unprivileged — prefer
`-sT -Pn -n` unless `--privileged` mode is on.

## Port scanning
| Tool | Web app | Network host | Stealth | Aggressive |
|---|---|---|---|---|
| **nmap** | `-sT -Pn -n -sV -sC -p 80,443,8080,8443,8000,9000` | `-sT -Pn -n -sV --top-ports 1000` (or `-sS -O` if privileged) | add `-T2` | add `-T4` |
| **rustscan** | `--ulimit 5000 -- -sV` | `--ulimit 5000 --batch-size 4500 --timeout 1500` | ulimit 1000, batch 500, timeout 3000 | ulimit 10000, batch 8000, timeout 800 |
| **masscan** | — | `--rate 1000 --banners` | `--rate 100` | `--rate 10000` (needs root) |

Scan the short list first (P18 ladder): `--top-ports 1000`/`-F`, full `-p-` only with a hypothesis.

## Content discovery (gobuster / ffuf / feroxbuster)
- Extensions by tech: **PHP** `-x php,html,txt,xml` · **.NET** `-x asp,aspx,html,txt` · **Java** `-x jsp,html,txt,xml` · default `-x html,php,txt,js`.
- Threads: moderate `-t 20` · stealth `ffuf -t 10 -p 1` · aggressive `-t 40..50`.
- `-w` is a real wordlist FILE (e.g. `/usr/share/seclists/Discovery/Web-Content/common.txt`).
- ffuf match codes: API `-mc 200,201,202,204,301,302,401,403` · web `-mc 200,204,301,302,307,401,403`.

## nuclei
- Severity: quick `-severity critical,high` · full `-severity critical,high,medium`.
- Tech tags from the fingerprint: `-tags wordpress|drupal|joomla|...`; `-tags tech` for info/version.
- Use `-jsonl` so HUITZ ingests findings cleanly.

## sqlmap
- DBMS from tech: **PHP** `--dbms=mysql --batch` · **.NET** `--dbms=mssql --batch` · default `--batch`.
- Depth: start low; aggressive `--level=3 --risk=2`. Prove by effect (leaked DB/row), not a 200.
- Only after a tech/version fact is recorded (fingerprint-before-exploit gate).

## hydra (credential attacks — approval-gated, keep attempts bounded)
- Service from the open port: 22→`ssh`, 21→`ftp`, 80→`http-get`.
- Pace: `-t 4 -w 30` (polite). Spray > 20 attempts needs an approval gate.

## Principle
Fingerprint → choose flags from this table → run once correctly (a bad invocation
is a dead-end). On a WAF/403/429, change payload/encoding, not just the port.

Credit: parameter intelligence adapted from HexStrike AI (MIT); see this folder's NOTICE.
