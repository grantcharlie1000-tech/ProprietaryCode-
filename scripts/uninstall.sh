#!/usr/bin/env sh
# AgentVault uninstaller for Linux and macOS.
#   sh scripts/uninstall.sh            remove agent integrations + program, KEEP the vault data
#   sh scripts/uninstall.sh --purge --yes   also permanently delete the vault (make a backup first!)
set -eu
APP_DIR="${AGENTVAULT_APP_DIR:-$HOME/.local/share/agentvault-app}"
BIN_DIR="${AGENTVAULT_BIN_DIR:-$HOME/.local/bin}"
if [ -x "$APP_DIR/venv/bin/agentvault" ]; then
  "$APP_DIR/venv/bin/agentvault" uninstall "$@"
elif command -v agentvault >/dev/null 2>&1; then
  agentvault uninstall "$@"
fi
rm -f "$BIN_DIR/agentvault"
rm -rf "$APP_DIR"
echo "AgentVault program removed."
