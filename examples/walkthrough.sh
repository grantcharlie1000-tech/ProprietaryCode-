#!/usr/bin/env sh
# End-to-end AgentVault walkthrough in a throwaway sandbox (does not touch your real vault).
#   sh examples/walkthrough.sh
set -eu
SANDBOX="$(mktemp -d)"
export AGENTVAULT_HOME="$SANDBOX/vault" AGENTVAULT_USER_HOME="$SANDBOX/home" AGENTVAULT_DISABLE_KEYRING=1
mkdir -p "$SANDBOX/home/.claude" "$SANDBOX/home/.codex"
AV="${AV:-agentvault}"

echo "== install (vault + Claude Code + Codex adapters)"
$AV install | grep -v "^      "          # hide the recovery key in this demo

echo "== create a project with git"
$AV new demo --directory "$SANDBOX/demo" --git
cd "$SANDBOX/demo"
mkdir -p shop tests
cat > shop/cart.py <<'PY'
"""Shopping cart. Prices are integer cents."""


def total(items):
    # sum line totals
    subtotal = 0
    for price, qty in items:
        subtotal += price * qty
    return subtotal
PY
cat > tests/test_cart.py <<'PY'
from shop.cart import total


def test_total():
    assert total([(250, 2), (100, 1)]) == 600
PY
git add -A && git -c user.email=demo@example.com -c user.name=demo commit -qm "cart"
$AV sync

echo "== Claude Code records a verified convention"
$AV --agent claude-code record --kind convention --title "Money is integer cents" \
  --body "Never use float for prices; see shop/cart.py" --paths shop/cart.py \
  --verified --evidence "python -m pytest -q: 1 passed"

echo "== Codex, in a later session, loads it before editing"
$AV --agent codex context "add a discount to the cart total" --paths shop/cart.py

echo "== an unauthorised agent is refused"
$AV --agent stranger context "anything" || echo "(refused as expected)"

echo "== optional: protected copy, verified by the original tests"
$AV protect --out "$SANDBOX/demo-protected" --test-cmd "python -m pytest -q -p no:cacheprovider"
sed -n '1,12p' "$SANDBOX/demo-protected/shop/cart.py"
echo "== reveal for agents"
$AV --agent codex reveal "$SANDBOX/demo-protected/shop/cart.py" | head -5

echo "== backup + integrity check"
$AV backup create --out "$SANDBOX/backup.avbak"
$AV verify
echo "sandbox: $SANDBOX"
