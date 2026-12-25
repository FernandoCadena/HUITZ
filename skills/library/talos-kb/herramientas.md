# herramientas.md — stack del laboratorio

Inventario de referencia del entorno ofensivo. No incluye rutas personales ni
binarios de terceros; cada analista instala lo que su distribución permita.

## Requisitos del harness
- `pi` (pi-coding-agent), con un proveedor de modelos configurado.
- `python3` (solo stdlib) para el validador, el runner y los reportes.
- `bash`, `git`, `grep`, `awk`, `sed`.

## Stack ofensivo sugerido
| Área | Herramientas |
| --- | --- |
| Red / recon | `nmap`, `masscan`, `rustscan`, `curl`, `dig` |
| Web | `ffuf`, `feroxbuster`, `gobuster`, `httpx`, `nuclei`, `sqlmap` |
| SMB / AD | `nxc` (NetExec), `impacket-*`, `kerbrute`, `smbclient`, `rpcclient`, `ldapsearch` |
| Shells / túneles | `nc`/`ncat`, `socat`, `chisel`, `ligolo-ng`, `ssh`, `sshpass`, `proxychains4`, `pwncat-cs` |
| Windows remoto | `evil-winrm`, `xfreerdp3`/`rdesktop` (+ `Xvfb`, `xdotool`, `xclip`, `scrot`), `mingw-w64` |
| Privesc / hashes | `hashcat`, `john`, `searchsploit` |
| Análisis | `strings`, `readelf`, `objdump`, `gdb`, `jadx`, `jdb` |

Los scripts propios del repo viven en `tools/` (recon rápido, kit de
recolección, `rdp-type`, `probe-egress.ps1`, `binder.py`/`bcli.py`,
`ssh-retry`). Wordlists: variable `WORDLISTS` (por defecto
`~/wordlists/seclists`).

## Exploits y búsqueda de PoCs
- `searchsploit` (Exploit-DB local): `searchsploit <producto>`, `--cve <CVE>`,
  `-j <ID>` para obtener la ruta exacta en JSON, `-u` para actualizar la base.
  Evitar `-p` en pipes (lanza xclip y puede colgar); usar `-j`.
- `tools/exploit-fetch` (alias local `exploit-fetch`): `search`, `get <ID>`
  (copia a `notes/exploits/` o descarga si no está local) y `update`.
- No hace falta `find /` para localizar exploits: la base vive en
  `/usr/share/exploitdb` y `searchsploit -j <ID>` devuelve la ruta exacta.

## Notas de instalación
- Python bajo PEP 668: `uv tool install` o `pipx`, nunca `pip` global.
- `ncat` no acepta `-e` como OpenBSD `nc`; para one-liners usar la variante
  que lo soporte o `socat`.
- `httpx` de ProjectDiscovery colisiona con el paquete Python homónimo;
  verificar el banner (`httpx -version`) antes de usarlo.
- JDWP se cubre con `jdb` + `jadx`/`jd-gui` para análisis estático.
- Impacket de Arch puede no publicar entrypoints `impacket-*`; crear symlinks
  en un directorio del `PATH` si faltan.
- Playbooks validados en `_playbooks/` (`freepbx.md`, `printer-stack.md`).
