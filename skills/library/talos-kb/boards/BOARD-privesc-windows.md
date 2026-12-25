---
name: privesc-windows-board
description: "Windows / Active Directory privilege escalation board (TALOS): SeImpersonate (potato), unquoted service paths, service ACLs, AlwaysInstallElevated, stored creds, autologon, scheduled tasks, GPP cpassword, ADCS ESC1-8, kerberoast, AS-REP, RBCD/ACL, SeBackup, LAPS, xp_cmdshell, WinRM, WES-NG. Invoke on a Windows foothold during privesc/lateral; work vectors backed by a confirmed capability."
phase: privesc
offensive: true
tags: [privesc, windows, active-directory, post-exploitation]
---

# BOARD privesc windows

| # | vector | comando | esperado | estado | evidencia |
| --- | --- | --- | --- | --- | --- |
| 1 | SeImpersonate | `whoami /priv` | PrintSpoofer/GodPotato | TODO | |
| 2 | rutas sin comillas | `wmic service get name,pathname` | ruta con espacio | TODO | |
| 3 | permisos de servicio | `accesschk` / sc qc | SERVICE_CHANGE_CONFIG | TODO | |
| 4 | AlwaysInstallElevated | `reg query HKLM\...\Installer` | 1 | TODO | |
| 5 | creds guardadas | `cmdkey /list` | credencial | TODO | |
| 6 | autologon | `reg query ...\Winlogon` | DefaultPassword | TODO | |
| 7 | tareas programadas | `schtasks /query /fo LIST /v` | script escribible | TODO | |
| 8 | GPP cpassword | `findstr /S cpassword \\sysvol\*.xml` | creds | TODO | |
| 9 | ADCS ESC1-8 | certipy find | plantilla abusable | TODO | |
| 10 | kerberoast | impacket-GetUserSPNs | hash | TODO | |
| 11 | AS-REP | impacket-GetNPUsers | hash | TODO | |
| 12 | RBCD / ACL | bloodhound | arista abusable | TODO | |
| 13 | SeBackup/SeRestore | `whoami /priv` | dump de SAM | TODO | |
| 14 | LAPS | `nxc ldap --laps` | password | TODO | |
| 15 | xp_cmdshell | `impacket-mssqlclient` | exec | TODO | |
| 16 | WinRM | `nxc winrm` | shell | TODO | |
| 17 | WES-NG | `wes.py systeminfo.txt` | CVE local | TODO | |
