#!/usr/bin/env bash
# HUITZ installer for Kali Linux (and Debian-family hosts).
#
# Installs HUITZ as a systemd service running as a dedicated unprivileged user,
# so it can drive the host's already-installed Kali tool suite. Run as root
# from a checkout of the repository:
#
#     sudo ./deploy/install-kali.sh
#
# Flags:
#   --no-bbot      skip installing the bbot OSINT orchestrator
#   --privileged   grant raw-socket tools (nmap -sS/-sU/-O, masscan) the needed
#                  capabilities + passwordless sudo for the service user
#                  (relaxes hardening; re-run without it to revert)
#   --arsenal      best-effort install the extra AD / internal / code-audit tools
#                  the arsenal-kit skills use (netexec, impacket, bloodhound,
#                  responder, kerbrute, certipy, semgrep, trufflehog, radare2, …)
#
# It is idempotent: re-running updates the binary and skills, preserves the
# existing /etc/huitz/huitz.env.
set -euo pipefail

PREFIX=/opt/huitz
STATE=/var/lib/huitz
ETC=/etc/huitz
USER_NAME=huitz
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# bbot (external OSINT orchestrator) is installed by default; --no-bbot skips it.
INSTALL_BBOT=1
# --privileged grants the service the privileges raw-socket tools need (nmap SYN/
# UDP/OS scans, masscan): file capabilities on those binaries, a systemd drop-in
# that allows them, and passwordless sudo for the service user. Off by default
# (the sandbox otherwise runs unprivileged).
PRIVILEGED=0
# --arsenal best-effort installs the extra AD / internal / code-audit tools the
# arsenal-kit skills reference (apt + pipx), so the agent can actually run them.
ARSENAL=0
for arg in "$@"; do
  case "$arg" in
    --no-bbot) INSTALL_BBOT=0 ;;
    --privileged) PRIVILEGED=1 ;;
    --arsenal) ARSENAL=1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "error: run as root (sudo $0)" >&2
  exit 1
fi

echo "==> Checking Go toolchain"
if ! command -v go >/dev/null 2>&1; then
  echo "error: Go is required to build HUITZ. Install with: apt-get install -y golang" >&2
  exit 1
fi

# HUITZ is pure Go (CGO-free, modernc.org/sqlite), so it builds natively on
# whatever architecture this machine is — including arm64 (Kali ARM on an Apple
# Silicon Mac). We just sanity-check that Go's target arch matches the host, so a
# cross-set GOARCH doesn't silently produce a binary that won't run here.
HOST_ARCH="$(uname -m)"
GO_ARCH="$(go env GOARCH)"
case "${HOST_ARCH}" in
  aarch64|arm64) HOST_GOARCH="arm64" ;;
  x86_64|amd64)  HOST_GOARCH="amd64" ;;
  armv7l|armv6l) HOST_GOARCH="arm" ;;
  *)             HOST_GOARCH="" ;;
esac
echo "    host arch: ${HOST_ARCH} · go builds for: ${GO_ARCH}"
if [ -n "${HOST_GOARCH}" ] && [ "${GO_ARCH}" != "${HOST_GOARCH}" ]; then
  echo "warning: Go is set to build for '${GO_ARCH}' but this host is '${HOST_ARCH}' (${HOST_GOARCH})." >&2
  echo "         The resulting binary may not run here. Unset GOARCH/GOOS to build native, e.g.:" >&2
  echo "           unset GOARCH GOOS; sudo -E ./deploy/install-kali.sh" >&2
fi

echo "==> Creating service user '${USER_NAME}'"
if ! id -u "${USER_NAME}" >/dev/null 2>&1; then
  useradd --system --home-dir "${STATE}" --shell /usr/sbin/nologin "${USER_NAME}"
fi

echo "==> Building binary"
( cd "${REPO_ROOT}" && go build -trimpath -o "${REPO_ROOT}/huitz" ./cmd/huitz )

echo "==> Installing to ${PREFIX}"
install -d -m 0755 "${PREFIX}"
install -m 0755 "${REPO_ROOT}/huitz" "${PREFIX}/huitz"
rm -rf "${PREFIX}/skills"
cp -r "${REPO_ROOT}/skills" "${PREFIX}/skills"
# Bundled SAST analyzer (pre-pentest static analysis; dependency-free Python).
rm -rf "${PREFIX}/tools"
cp -r "${REPO_ROOT}/tools" "${PREFIX}/tools"
if ! command -v python3 >/dev/null 2>&1; then
  echo "    note: python3 not found — SAST (run_sast) needs it: apt-get install -y python3"
fi

echo "==> Creating state dir ${STATE}"
install -d -o "${USER_NAME}" -g "${USER_NAME}" -m 0750 "${STATE}"
install -d -o "${USER_NAME}" -g "${USER_NAME}" -m 0750 "${STATE}/data"

echo "==> Installing config ${ETC}/huitz.env"
install -d -m 0750 "${ETC}"
if [[ ! -f "${ETC}/huitz.env" ]]; then
  # Default to the recommended local-only autonomous config (planner-worker pool,
  # budgets, evidence capture, OOB, local cookies). Fill the few REPLACE_ME keys.
  src="${REPO_ROOT}/deploy/huitz.env.recommended"
  [[ -f "$src" ]] || src="${REPO_ROOT}/deploy/huitz.env.example"
  install -m 0640 "$src" "${ETC}/huitz.env"
  chown root:"${USER_NAME}" "${ETC}/huitz.env"
  echo "    created ${ETC}/huitz.env from $(basename "$src")"
  echo "    EDIT IT: replace the REPLACE_ME values (LLM key(s), API token, search key, OOB URL)"
else
  echo "    kept existing ${ETC}/huitz.env"
fi

echo "==> Installing systemd unit"
install -m 0644 "${REPO_ROOT}/deploy/huitz.service" /etc/systemd/system/huitz.service

DROPIN_DIR=/etc/systemd/system/huitz.service.d
SUDOERS=/etc/sudoers.d/huitz
if [[ $PRIVILEGED -eq 1 ]]; then
  echo "==> Privileged mode: granting raw-socket capabilities + sudo"
  # 1) File capability on the raw-socket scanners. ONLY cap_net_raw (open raw
  #    sockets) — NOT cap_net_admin, which could let a tool reconfigure the VM's
  #    interfaces/routes and knock out networking. And only nmap/masscan: the ARP
  #    tools (arp-scan, netdiscover) are intentionally left unprivileged so they
  #    cannot flood the local segment and disrupt a VMware host link.
  for t in nmap masscan; do
    p="$(command -v "$t" 2>/dev/null || true)"
    if [[ -n "$p" ]]; then
      setcap cap_net_raw+eip "$p" 2>/dev/null \
        && echo "    setcap $t ($p)" \
        || echo "    WARNING: setcap failed for $t ($p)"
    fi
  done
  # Strip caps an earlier version may have granted to ARP/raw L2 tools.
  for t in nping hping3 arp-scan netdiscover; do
    p="$(command -v "$t" 2>/dev/null || true)"
    [[ -n "$p" ]] && setcap -r "$p" 2>/dev/null || true
  done
  # 2) systemd drop-in: file caps only apply when NoNewPrivileges is off; also
  #    grant the caps ambiently so the dropped tool user keeps them.
  mkdir -p "$DROPIN_DIR"
  # NoNewPrivileges must be OFF for the file capabilities set above to apply to
  # the spawned tools. We do NOT set AmbientCapabilities: bubblewrap/firejail
  # inherit them and abort ("Unexpected capabilities but not setuid"), and the
  # file caps alone are enough. Privileged mode also disables the isolation
  # wrapper (below), since it would strip those caps anyway.
  cat > "${DROPIN_DIR}/privileged.conf" <<'UNIT'
[Service]
# HUITZ --privileged: allow raw-socket pentest tools (nmap -sS/-sU/-O, masscan).
NoNewPrivileges=false
UNIT
  # 3) Passwordless sudo for the service user (you asked for sudo). Validated
  #    before install so a bad file never breaks sudo.
  echo "${USER_NAME} ALL=(ALL) NOPASSWD: ALL" > "${SUDOERS}.tmp"
  chmod 0440 "${SUDOERS}.tmp"
  if visudo -cf "${SUDOERS}.tmp" >/dev/null 2>&1; then
    mv "${SUDOERS}.tmp" "${SUDOERS}"
    echo "    sudoers: ${USER_NAME} NOPASSWD: ALL"
  else
    rm -f "${SUDOERS}.tmp"
    echo "    WARNING: sudoers validation failed; skipped"
  fi
  # 4) Flag it in the env so the agent is told raw scans are available, and turn
  #    the isolation wrapper off (bwrap/firejail strip caps and choke on them).
  if ! grep -q '^HUITZ_PRIVILEGED=' "${ETC}/huitz.env" 2>/dev/null; then
    echo "HUITZ_PRIVILEGED=1" >> "${ETC}/huitz.env"
  else
    sed -i 's/^HUITZ_PRIVILEGED=.*/HUITZ_PRIVILEGED=1/' "${ETC}/huitz.env"
  fi
  if grep -q '^HUITZ_SANDBOX_WRAP=' "${ETC}/huitz.env" 2>/dev/null; then
    sed -i 's/^HUITZ_SANDBOX_WRAP=.*/HUITZ_SANDBOX_WRAP=none/' "${ETC}/huitz.env"
  else
    echo "HUITZ_SANDBOX_WRAP=none" >> "${ETC}/huitz.env"
  fi
  echo "    NOTE: privileged mode relaxes service hardening (NoNewPrivileges off)."
else
  # Re-running without --privileged reverts to the hardened defaults.
  if [[ -f "${DROPIN_DIR}/privileged.conf" || -f "${SUDOERS}" ]]; then
    echo "==> Removing privileged mode (run with --privileged to re-enable)"
    rm -f "${DROPIN_DIR}/privileged.conf" "${SUDOERS}"
    rmdir "${DROPIN_DIR}" 2>/dev/null || true
    sed -i 's/^HUITZ_PRIVILEGED=.*/HUITZ_PRIVILEGED=0/' "${ETC}/huitz.env" 2>/dev/null || true
  fi
  # Strip any file capabilities a previous privileged install left on the tools,
  # so reverting truly drops them.
  for t in nmap masscan nping hping3 arp-scan netdiscover; do
    p="$(command -v "$t" 2>/dev/null || true)"
    [[ -n "$p" ]] && setcap -r "$p" 2>/dev/null || true
  done
fi

systemctl daemon-reload
systemctl enable huitz.service >/dev/null 2>&1 || true

if [[ $INSTALL_BBOT -eq 1 ]]; then
  echo "==> Installing bbot (OSINT orchestrator; --no-bbot to skip)"
  if command -v bbot >/dev/null 2>&1; then
    echo "    bbot already installed ($(command -v bbot))"
  else
    # Install globally so the unprivileged '${USER_NAME}' service user can run it.
    # Best-effort: a failure here (offline, pip policy) must not abort the install.
    ok=0
    if command -v pipx >/dev/null 2>&1 || apt-get install -y pipx >/dev/null 2>&1; then
      if pipx install --global bbot >/dev/null 2>&1; then ok=1
      elif PIPX_HOME=/opt/pipx PIPX_BIN_DIR=/usr/local/bin pipx install bbot >/dev/null 2>&1; then ok=1
      fi
    fi
    if [[ $ok -eq 0 ]]; then
      pip install --break-system-packages bbot >/dev/null 2>&1 && ok=1 || true
    fi
    if [[ $ok -eq 1 ]] && command -v bbot >/dev/null 2>&1; then
      echo "    bbot installed ($(command -v bbot))"
    else
      echo "    WARNING: could not install bbot automatically. Install it later with:"
      echo "               pipx install --global bbot    # or: pip install --break-system-packages bbot"
    fi
  fi
fi

if [[ $ARSENAL -eq 1 ]]; then
  echo "==> Installing arsenal tools (AD / internal / code-audit; best-effort)"
  echo "    (checking what is already present first — nothing reinstalled)"
  updated=0
  # apt packages present in Kali's repos, each paired with the binary that proves
  # it is already installed ("pkg:binary"). If the binary is on PATH we skip the
  # package entirely so apt is only run for what is genuinely missing. Some
  # packages (ldap-utils, seclists) are wordlist/util bundles — a representative
  # file/binary stands in.
  for entry in netexec:netexec crackmapexec:crackmapexec python3-impacket:impacket \
               impacket-scripts:impacket-smbserver bloodhound.py:bloodhound-python \
               responder:responder kerbrute:kerbrute ldap-utils:ldapsearch \
               smbclient:smbclient enum4linux-ng:enum4linux-ng evil-winrm:evil-winrm \
               seclists:seclists radare2:radare2 gdb:gdb apktool:apktool jadx:jadx \
               binwalk:binwalk foremost:foremost exiftool:exiftool steghide:steghide \
               checksec:checksec ropgadget:ROPgadget binutils:strings \
               spiderfoot:spiderfoot recon-ng:recon-ng sherlock:sherlock \
               ffuf:ffuf feroxbuster:feroxbuster wafw00f:wafw00f amass:amass \
               subfinder:subfinder katana:katana gau:gau httpx-toolkit:httpx-toolkit \
               trivy:trivy; do
    pkg="${entry%%:*}"; bin="${entry##*:}"
    if command -v "$bin" >/dev/null 2>&1; then
      echo "    found: $bin ($(command -v "$bin")) — skip $pkg"
      continue
    fi
    # seclists has no binary; check the common wordlist path before installing.
    if [ "$pkg" = "seclists" ] && [ -d /usr/share/seclists ]; then
      echo "    found: /usr/share/seclists — skip seclists"
      continue
    fi
    if [ "$updated" -eq 0 ]; then apt-get update -qq >/dev/null 2>&1 || true; updated=1; fi
    apt-get install -y "$pkg" >/dev/null 2>&1 && echo "    apt: installed $pkg" || echo "    (apt: $pkg not available)"
  done
  # pipx tools (isolated, global so the service user can run them). "tool:binary".
  for entry in certipy-ad:certipy semgrep:semgrep prowler:prowler scoutsuite:scout checkov:checkov arjun:arjun; do
    t="${entry%%:*}"; bin="${entry##*:}"
    if command -v "$bin" >/dev/null 2>&1; then
      echo "    found: $bin ($(command -v "$bin")) — skip $t"
      continue
    fi
    if command -v pipx >/dev/null 2>&1 || apt-get install -y pipx >/dev/null 2>&1; then
      pipx install --global "$t" >/dev/null 2>&1 && echo "    pipx: installed $t" || echo "    (pipx: $t failed)"
    fi
  done
  # trufflehog (official installer) — only if missing.
  if command -v trufflehog >/dev/null 2>&1; then
    echo "    found: trufflehog ($(command -v trufflehog)) — skip"
  else
    curl -sSfL https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/scripts/install.sh 2>/dev/null | sh -s -- -b /usr/local/bin >/dev/null 2>&1 \
      && echo "    installed trufflehog" || echo "    (trufflehog install skipped)"
  fi
  echo "    (heavy tools — ghidra, sliver, frida — install manually if needed)"
fi

echo "==> Tool coverage on this host"
"${PREFIX}/huitz" doctor || true

cat <<EOF

HUITZ installed.

Next steps:
  1. Edit ${ETC}/huitz.env  (LLM key, API token; set HUITZ_ALLOW_TOOL_EXEC=1 when ready)
  2. sudo systemctl start huitz
  3. journalctl -u huitz -f        # watch logs (and the setup token if unset)

The service listens on HUITZ_ADDR (default 127.0.0.1:8799). Authorize a scope
before launching any task — HUITZ refuses to act against an empty scope.
EOF
