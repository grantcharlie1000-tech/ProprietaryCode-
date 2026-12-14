#!/usr/bin/env sh
# AgentVault uninstaller for Linux and macOS.
#   sh scripts/uninstall.sh          remove CLI & agent integrations, keep private master maps
#   sh scripts/uninstall.sh --purge  also delete private master maps & snapshots
set -eu

APP_DIR="${AGENTVAULT_APP_DIR:-$HOME/.local/share/agentvault-app}"
BIN_DIR="${AGENTVAULT_BIN_DIR:-$HOME/.local/bin}"

if [ -x "$APP_DIR/venv/bin/python" ]; then
  "$APP_DIR/venv/bin/python" -m agentvault._auto remove-agents || true
fi

if [ "${1:-}" = "--purge" ]; then
  VAULT_DIR="${AGENTVAULT_HOME:-}"
  if [ -z "$VAULT_DIR" ]; then
    case "$(uname -s)" in
      Darwin*) VAULT_DIR="$HOME/Library/Application Support/AgentVault" ;;
      *)       VAULT_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/agentvault" ;;
    esac
  fi
  rm -rf "$VAULT_DIR"
  echo "Deleted private vault at $VAULT_DIR."
fi

rm -f "$BIN_DIR/agentvault"
rm -rf "$APP_DIR"
echo "AgentVault removed."
