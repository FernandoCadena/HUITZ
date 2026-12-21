#!/usr/bin/env bash
# HUITZ uninstaller for Kali Linux (and Debian-family hosts).
#
# Reverts what deploy/install-kali.sh set up. The DEFAULT is migration-safe: it
# stops and removes the service and the program, but KEEPS your data (SQLite DB
# + tamper-evident evidence ledger and its signing key) and your config
# (/etc/huitz/huitz.env, which holds secrets), so a newer version reinstalled
# afterwards picks up right where you left off.
#
#   sudo ./deploy/uninstall-kali.sh                 # migration: remove program, keep data+config
#   sudo ./deploy/uninstall-kali.sh --backup        # same, but archive data+config first
#   sudo ./deploy/uninstall-kali.sh --purge         # ALSO delete data, config and the service user
#   sudo ./deploy/uninstall-kali.sh --purge --backup --yes
#
# Flags:
#   --backup[=PATH]  Archive the DB, data dir and config to a .tar.gz before
#                    removing anything (default PATH: /var/lib/huitz-backup-<ts>.tar.gz,
#                    or the current dir if /var/lib is gone). Always safe to add.
#   --purge          Full clean slate for a fresh install: delete /var/lib/huitz
#                    (DB + EVIDENCE), /etc/huitz (secrets), the systemd drop-in
#                    and sudoers from privileged mode, strip tool capabilities,
#                    and remove the 'huitz' service user. Destroys the evidence
#                    signing key, so past findings can no longer be
#                    cryptographically verified. Prompts unless --yes.
#   --keep-user      With --purge, keep the 'huitz' service user.
#   --yes            Do not prompt for confirmation on --purge.
#   --help           Show this help.
set -euo pipefail

PREFIX=/opt/huitz
STATE=/var/lib/huitz
ETC=/etc/huitz
USER_NAME=huitz
UNIT=/etc/systemd/system/huitz.service

PURGE=0
BACKUP=0
BACKUP_PATH=""
ASSUME_YES=0
KEEP_USER=0

for arg in "$@"; do
  case "$arg" in
    --purge) PURGE=1 ;;
    --backup) BACKUP=1 ;;
    --backup=*) BACKUP=1; BACKUP_PATH="${arg#*=}" ;;
    --yes|-y) ASSUME_YES=1 ;;
    --keep-user) KEEP_USER=1 ;;
    --help|-h)
      sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'
      exit 0 ;;
    *) echo "error: unknown flag '$arg' (see --help)" >&2; exit 2 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "error: run as root (sudo $0)" >&2
  exit 1
fi

# Detect whether anything is actually installed, so re-running is harmless.
INSTALLED=0
[[ -e "$UNIT" || -d "$PREFIX" || -d "$STATE" || -d "$ETC" ]] && INSTALLED=1
if id -u "$USER_NAME" >/dev/null 2>&1; then INSTALLED=1; fi
if [[ $INSTALLED -eq 0 ]]; then
  echo "HUITZ does not appear to be installed (nothing to do)."
  exit 0
fi

# ---------------------------------------------------------------------------
# Optional backup FIRST, before anything is removed.
# ---------------------------------------------------------------------------
if [[ $BACKUP -eq 1 ]]; then
  ts="$(date +%Y%m%d-%H%M%S)"
  if [[ -z "$BACKUP_PATH" ]]; then
    if [[ -d /var/lib ]]; then
      BACKUP_PATH="/var/lib/huitz-backup-${ts}.tar.gz"
    else
      BACKUP_PATH="./huitz-backup-${ts}.tar.gz"
    fi
  fi
  srcs=()
  [[ -d "$STATE" ]] && srcs+=("$STATE")
  [[ -d "$ETC" ]] && srcs+=("$ETC")
  if [[ ${#srcs[@]} -gt 0 ]]; then
    echo "==> Backing up ${srcs[*]} -> ${BACKUP_PATH}"
    tar -czf "$BACKUP_PATH" "${srcs[@]}" 2>/dev/null || {
      echo "error: backup failed; aborting before removing anything" >&2
      exit 1
    }
    chmod 0600 "$BACKUP_PATH" || true
    echo "    backup written (keep it safe; it contains secrets and the evidence key)"
  else
    echo "==> Nothing to back up (no data or config dirs)"
  fi
fi

# ---------------------------------------------------------------------------
# Confirm destructive purge.
# ---------------------------------------------------------------------------
if [[ $PURGE -eq 1 && $ASSUME_YES -eq 0 ]]; then
  echo
  echo "WARNING: --purge will permanently delete:"
  echo "  - ${STATE}       (SQLite DB and the tamper-evident EVIDENCE ledger + signing key)"
  echo "  - ${ETC}         (huitz.env — API token, LLM key and other secrets)"
  [[ $KEEP_USER -eq 0 ]] && echo "  - service user '${USER_NAME}'"
  echo "Past findings will no longer be cryptographically verifiable."
  [[ $BACKUP -eq 0 ]] && echo "You did NOT pass --backup. Consider re-running with --backup first."
  echo
  read -r -p "Type 'purge' to confirm: " reply
  if [[ "$reply" != "purge" ]]; then
    echo "Aborted; nothing was removed."
    exit 1
  fi
fi

# ---------------------------------------------------------------------------
# Stop and remove the service.
# ---------------------------------------------------------------------------
if command -v systemctl >/dev/null 2>&1; then
  echo "==> Stopping and disabling the service"
  systemctl stop huitz.service 2>/dev/null || true
  systemctl disable huitz.service 2>/dev/null || true
  if [[ -e "$UNIT" ]]; then
    rm -f "$UNIT"
    systemctl daemon-reload 2>/dev/null || true
    systemctl reset-failed huitz.service 2>/dev/null || true
  fi
  # Privileged-mode artifacts are part of the service config: remove them so a
  # reinstall starts from the hardened defaults.
  if [[ -d /etc/systemd/system/huitz.service.d ]]; then
    echo "==> Removing systemd drop-in (privileged mode)"
    rm -rf /etc/systemd/system/huitz.service.d
    systemctl daemon-reload 2>/dev/null || true
  fi
  if [[ -f /etc/sudoers.d/huitz ]]; then
    echo "==> Removing sudoers drop-in (/etc/sudoers.d/huitz)"
    rm -f /etc/sudoers.d/huitz
  fi
else
  echo "==> systemctl not found; skipping service teardown"
fi

# ---------------------------------------------------------------------------
# Remove the program (binary + skills). Never touches data/config.
# ---------------------------------------------------------------------------
if [[ -d "$PREFIX" ]]; then
  echo "==> Removing program at ${PREFIX}"
  rm -rf "${PREFIX:?}"
fi

# ---------------------------------------------------------------------------
# Purge data, config and user, if requested.
# ---------------------------------------------------------------------------
if [[ $PURGE -eq 1 ]]; then
  if [[ -d "$STATE" ]]; then
    echo "==> Purging data ${STATE}"
    rm -rf "${STATE:?}"
  fi
  if [[ -d "$ETC" ]]; then
    echo "==> Purging config ${ETC}"
    rm -rf "${ETC:?}"
  fi
  # Strip file capabilities a privileged install granted to raw-socket tools, so
  # the host returns to a clean state.
  echo "==> Stripping tool capabilities (nmap/masscan/...)"
  for t in nmap masscan nping hping3 arp-scan netdiscover; do
    p="$(command -v "$t" 2>/dev/null || true)"
    [[ -n "$p" ]] && setcap -r "$p" 2>/dev/null || true
  done
  if [[ $KEEP_USER -eq 0 ]] && id -u "$USER_NAME" >/dev/null 2>&1; then
    echo "==> Removing service user '${USER_NAME}'"
    userdel "$USER_NAME" 2>/dev/null || true
  fi
else
  echo "==> Keeping data (${STATE}) and config (${ETC}) for migration"
  echo "    the 'huitz' service user is kept too"
fi

cat <<EOF

HUITZ uninstalled.
EOF

if [[ $PURGE -eq 0 ]]; then
  cat <<EOF
Your data and config were preserved. To migrate to a newer version:

  git pull                       # or check out the new release
  sudo ./deploy/install-kali.sh  # rebuilds, keeps ${ETC}/huitz.env and ${STATE}
  sudo systemctl start huitz

The DB is self-migrating: new tables are created on open, so existing
engagements, findings and the evidence ledger carry forward.
EOF
else
  cat <<EOF
Full purge complete. Nothing of HUITZ remains on this host.
EOF
  [[ $BACKUP -eq 1 ]] && echo "A backup was saved at: ${BACKUP_PATH}"
fi
