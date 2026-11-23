#!/usr/bin/env sh
# AgentVault installer for Linux and macOS.
#   sh scripts/install.sh [agentvault install options...]
# e.g.  sh scripts/install.sh --agents claude-code,codex --keystore passphrase
# Environment:
#   AGENTVAULT_APP_DIR   where the private Python environment goes (default ~/.local/share/agentvault-app)
#   AGENTVAULT_BIN_DIR   where the `agentvault` command is linked (default ~/.local/bin)
#   AGENTVAULT_SOURCE    pip source to install (default: this checkout, else the GitHub repository)
set -eu

REPO_URL="git+https://github.com/grantcharlie1000-tech/ProprietaryCode-.git"
APP_DIR="${AGENTVAULT_APP_DIR:-$HOME/.local/share/agentvault-app}"
BIN_DIR="${AGENTVAULT_BIN_DIR:-$HOME/.local/bin}"

case "$(uname -s)" in
  Linux*)  OS=linux ;;
  Darwin*) OS=macos ;;
  *) echo "Unsupported OS $(uname -s); on Windows use scripts/install.ps1" >&2; exit 1 ;;
esac

PY=""
for c in python3.13 python3.12 python3.11 python3.10 python3; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
    PY="$c"; break
  fi
done
[ -n "$PY" ] || { echo "AgentVault needs Python 3.10+ (python3 not found or too old)" >&2; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
if [ -n "${AGENTVAULT_SOURCE:-}" ]; then
  SRC="$AGENTVAULT_SOURCE"
elif [ -f "$SCRIPT_DIR/../pyproject.toml" ] && [ -f "$SCRIPT_DIR/../SKILL.md" ]; then
  SRC="$(cd "$SCRIPT_DIR/.." && pwd)"
else
  SRC="$REPO_URL"
fi

echo "==> AgentVault installer ($OS, $($PY --version))"
echo "    app environment: $APP_DIR"
mkdir -p "$APP_DIR" "$BIN_DIR"
"$PY" -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/python" -m pip install --quiet --upgrade pip
if ! "$APP_DIR/venv/bin/python" -m pip install --quiet "agentvault[keyring] @ $SRC" 2>/dev/null \
   && ! "$APP_DIR/venv/bin/python" -m pip install --quiet "$SRC[keyring]" 2>/dev/null; then
  echo "    (keyring extra unavailable; installing without OS keyring support)"
  "$APP_DIR/venv/bin/python" -m pip install --quiet "$SRC"
fi
ln -sf "$APP_DIR/venv/bin/agentvault" "$BIN_DIR/agentvault"
echo "==> linked $BIN_DIR/agentvault"

"$BIN_DIR/agentvault" install "$@"

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) echo; echo "NOTE: add $BIN_DIR to your PATH, e.g.:  echo 'export PATH=\"$BIN_DIR:\$PATH\"' >> ~/.profile" ;;
esac
