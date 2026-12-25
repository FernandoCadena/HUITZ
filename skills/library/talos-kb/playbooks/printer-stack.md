---
name: playbook-printer-stack
description: "Fake printer stack playbook (TALOS, lab-validated): LPD job-name command injection, PJL FS sandbox escape via path traversal, and an SCM_RIGHTS/Unix-socket root watchdog chain. Invoke when a target exposes a custom LPD/jetdirect/PJL printer service."
phase: exploitation
offensive: true
tags: [playbook, printer, lpd, pjl, sandbox-escape]
---

# PLAYBOOK — Fake printer stack (LPD + PJL FS sandbox)

Huella: portal web "Document Archiving/Printer" minimal, nginx delante de Flask;
por detrás demonios Python (LPD 1515 + jetdirect 9100 loopback + watchdog root).
La página suele mencionar RFC 1179/legacy/intake processor. Un ZIP de descarga
suele traer el código fuente del servicio.

## Arquitectura típica
- nginx → Flask — panel administrativo detrás.
- LPD custom (usuario sin privilegios, p. ej. `lp`): `job-name` → `Popen(shell=True)` sin sanitizar.
- jetdirect.py (usuario medio) en 127.0.0.1:<alto> simulando HP LaserJet: protocolo PJL FS con `root_dir` = working dir; `_translate = normpath(root + lstrip("/"))` sin exclusiones → `../../../` escapa.
- watchdog root: escanea el log del usuario medio; socket Unix `mgmt.sock` (root:grupo-medio 660); ante FSQUERY/FSUPLOAD/FSDOWNLOAD responde con `SCM_RIGHTS` adjuntando FDs de `commands.log` y `admin_pins.conf`; luego trunca el log.

## Cadena probada
1. Inyección en job-name LPD: `Jx'; <CMD>; #`. Para consulta interactiva: un **binder one-shot multipuerto** (recibe comando terminado en NUL, lo ejecuta y devuelve stdout/stderr). Evitar capas de quoting: pasar siempre base64.
2. Escape de sandbox PJL (usuario medio):
   - FSDIRLIST: `NAME="../../../"` lista `/`.
   - FSUPLOAD: `NAME` + `SIZE=<real>` importa; sin SIZE falla silencioso.
   - FSDOWNLOAD: nombre + SIZE exacto → escritura como usuario medio.
   - Persistencia: FSDOWNLOAD a `../.ssh/authorized_keys` → SSH con clave.
3. Robo de credencial root (usuario medio → root):
   - Envenenar el log con `@PJL FSQUERY X` (FSDOWNLOAD al path del log, SIZE=len).
   - Conectar inmediatamente a `mgmt.sock` y leer FDs anciliares con `recvmsg`; leer el FD de `admin_pins.conf`.
   - Si el estado no es ALERT, repetir (cada conexión dispara un escaneo).
4. `su - root` con la password filtrada (el watchdog corre como root).

## Gotchas
1. `recv()` descarta datos anciliarios: usar `recvmsg` cuando se espera `SCM_RIGHTS`.
2. Binder interactivo con `bash -i` rompe sin PTY; usar "recv command + subprocess.run".
3. `dup2` triple: llamar `os.dup2(fd, 0)`, `os.dup2(fd, 1)`, `os.dup2(fd, 2)`, no repetir `dup2(fd,fd)`.
4. `python3 -` con `setsid` y `</dev/null` necesita script guardado en archivo antes de ejecutar.
5. FILEERROR es genérico; verificar directorios por separado.
6. Conexiones con SIZE inválido pueden resetear el engine PJL.
