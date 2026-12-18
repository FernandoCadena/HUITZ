#!/usr/bin/env bash
# HUITZ installer for Kali Linux (and Debian-family hosts).
#
# Installs HUITZ as a systemd service running as a dedicated unprivileged user,
# so it can drive the host's already-installed Kali tool suite. Run as root
# from a checkout of the repository:
#
#     sudo ./deploy/install-kali.sh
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
for arg in "$@"; do
  case "$arg" in
    --no-bbot) INSTALL_BBOT=0 ;;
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

echo "==> Creating state dir ${STATE}"
install -d -o "${USER_NAME}" -g "${USER_NAME}" -m 0750 "${STATE}"
install -d -o "${USER_NAME}" -g "${USER_NAME}" -m 0750 "${STATE}/data"

echo "==> Installing config ${ETC}/huitz.env"
install -d -m 0750 "${ETC}"
if [[ ! -f "${ETC}/huitz.env" ]]; then
  install -m 0640 "${REPO_ROOT}/deploy/huitz.env.example" "${ETC}/huitz.env"
  chown root:"${USER_NAME}" "${ETC}/huitz.env"
  echo "    created ${ETC}/huitz.env — EDIT IT (set HUITZ_LLM_API_KEY, HUITZ_API_TOKEN)"
else
  echo "    kept existing ${ETC}/huitz.env"
fi

echo "==> Installing systemd unit"
install -m 0644 "${REPO_ROOT}/deploy/huitz.service" /etc/systemd/system/huitz.service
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
