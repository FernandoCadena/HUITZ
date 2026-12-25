---
name: privesc-linux-board
description: "Linux privilege escalation board (TALOS): a 20-vector checklist (sudo -l, SUID/SGID, capabilities, cron/timers, writable services/passwd, dangerous groups docker/lxd/disk, creds in files, SSH keys, NFS no_root_squash, PATH/wildcard/logrotate, sockets, kernel, PwnKit, container escape) with command, expected signal and evidence. Invoke on a Linux foothold during privesc; work only vectors backed by a confirmed capability."
phase: privesc
offensive: true
tags: [privesc, linux, post-exploitation, gtfobins]
---

# BOARD privesc linux

| # | vector | comando | esperado | estado | evidencia |
| --- | --- | --- | --- | --- | --- |
| 1 | sudo sin pass | `sudo -l` | NOPASSWD o GTFOBins | TODO | |
| 2 | SUID | `find / -perm -4000 -type f 2>/dev/null` | binario GTFOBins | TODO | |
| 3 | SGID | `find / -perm -2000 -type f 2>/dev/null` | grupo abusable | TODO | |
| 4 | capabilities | `getcap -r / 2>/dev/null` | cap_setuid | TODO | |
| 5 | cron | `cat /etc/crontab /etc/cron.*/* 2>/dev/null` | script escribible | TODO | |
| 6 | timers | `systemctl list-timers --all` | unidad escribible | TODO | |
| 7 | servicios | `ps aux --forest` + permisos | unit o PATH escribible | TODO | |
| 8 | passwd escribible | `ls -l /etc/passwd /etc/shadow` | escritura directa | TODO | |
| 9 | grupos | `id` | docker/lxd/disk/backup | TODO | |
| 10 | creds en archivos | `grep -riE "pass\|token\|key" ~ /var/www /opt /srv 2>/dev/null` | plaintext | TODO | |
| 11 | historial/backups | `cat ~/.*history; find / -name "*.bak" -o -name "*.old" 2>/dev/null` | creds | TODO | |
| 12 | claves SSH | `find / -name "id_*" -o -name "authorized_keys" 2>/dev/null` | clave usable | TODO | |
| 13 | NFS | `showmount -e <IP>`; `cat /etc/exports` | no_root_squash | TODO | |
| 14 | PATH hijack | `sudo -l` + env_keep | PATH relativo | TODO | |
| 15 | wildcard | cron con tar/rsync/chown/7z | inyección | TODO | |
| 16 | logrotate | `cat /etc/logrotate.d/*` | script escribible | TODO | |
| 17 | sockets | `ss -tulpn`; `ls -l /run /tmp` | socket de root | TODO | |
| 18 | kernel | `uname -a`; searchsploit/LES | exploit público | TODO | |
| 19 | PwnKit/polkit | `pkexec --version`; CVE-2021-4034 | root | TODO | |
| 20 | container | `cat /proc/1/cgroup`; `ls /.dockerenv` | escape | TODO | |
