---
name: ctf-workflow
description: "CTF solving workflow (ported from HexStrike AI): per-category tools and strategies for web, crypto, pwn, forensics, reverse-engineering, OSINT and misc challenges. Invoke on a CTF task to pick the right tools and attack strategies for the challenge category."
phase: exploit
offensive: true
tags: [ctf, pwn, crypto, forensics, reverse-engineering, stego]
---

# CTF solving workflow — tools + strategies by category

Classify the challenge, then use the matching tools and work the strategies in
order. Record the flag as a finding with the exact command/artifact that produced
it (evidence by effect).

## web
- Tools: httpx, katana, waybackurls, gau, whatweb · gobuster/dirsearch/feroxbuster · sqlmap, dalfox, nikto · arjun, paramspider.
- Strategies: source/JS analysis → directory traversal → SQLi in every param → XSS → auth bypass → session/token manipulation → file-upload bypass.

## crypto
- Tools: hashcat, john, hash-identifier/hashid · cipher-identifier, frequency analysis, substitution solver · factordb/yafu/rsatool (RSA) · sage, openssl, gpg.
- Strategies: frequency analysis → known-plaintext → weak keys → implementation flaws → side channels → mathematical attacks (small e, common modulus, Wiener…).

## pwn (binary exploitation)
- Tools: checksec, file, strings, objdump, readelf → pwntools, ropper, ROPgadget, one_gadget → gdb (peda/gef), ltrace, strace → angr, ghidra, radare2.
- Strategies: checksec first; buffer overflow → format string → ROP chains → heap exploitation → race conditions → integer overflow. Build the exploit with pwntools; prove by a shell/flag read.

## forensics
- Tools: binwalk, foremost, photorec, exiftool · steghide, zsteg, stegsolve, outguess · volatility3 (memory) · wireshark/tcpdump (pcap).
- Strategies: file carving → metadata → steganography → memory analysis → network analysis → timeline.

## rev (reverse engineering)
- Tools: ghidra, radare2, strings (static) · gdb, ltrace, strace (dynamic) · upx/detect-it-easy (unpack).
- Strategies: static → dynamic → defeat anti-debugging → unpack → recover the algorithm.

## osint
- Tools: sherlock, social-analyzer, theharvester · whois, dig, amass · shodan, censys, recon-ng. (Third-party sources need the recon-hosts allowlist.)

## misc
- Encoding (base64/base32/hex/rot13), compression (zip/7z/rar/tar), esoteric langs (brainfuck/whitespace/piet).

## Discipline
Many CTF tools analyze local artifacts (no network) — fine. Anything touching a
remote CTF host stays in the authorized scope. Record the flag with its proof.

Credit: category tools/strategies adapted from HexStrike AI (MIT); see NOTICE.
