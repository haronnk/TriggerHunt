#!/usr/bin/env bash
# One-command setup for the TriggerHunt demo on Ubuntu / WSL / GitHub Codespaces.
#   bash scripts/setup.sh
# Installs: faketime + strace (apt), uv (Python manager), Python deps, TypeScript benchmark deps.
# Then runs a 20-second self-check. Safe to run again.
set -euo pipefail
cd "$(dirname "$0")/.."
say() { printf '\n\033[1;36m>> %s\033[0m\n' "$1"; }

say "System packages (faketime, strace, Node.js) - may ask for your password"
NEED=""
command -v faketime >/dev/null || NEED="$NEED faketime"
command -v strace   >/dev/null || NEED="$NEED strace"
command -v node     >/dev/null || NEED="$NEED nodejs npm"
if [ -n "$NEED" ]; then sudo apt-get update -qq && sudo apt-get install -y -qq $NEED; fi
NODE_MAJOR=$(node -p 'process.versions.node.split(".")[0]')
if [ "$NODE_MAJOR" -lt 22 ]; then
  echo "Node.js $NODE_MAJOR is too old for the TypeScript servers (need 22+). Installing Node 22 ..."
  curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash - && sudo apt-get install -y -qq nodejs
fi

say "uv (Python package manager)"
if ! command -v uv >/dev/null; then
  curl -LsSf https://astral.sh/uv/install.sh | sh
  export PATH="$HOME/.local/bin:$PATH"
fi

say "Python 3.12 + project dependencies (first time: 1-2 minutes)"
uv sync --group dashboard

say "TypeScript benchmark servers"
npm install --prefix benchmark --no-audit --no-fund --silent

say "Self-check"
OUT=$(mktemp -d)
uv run -q python -m explorer.runner benchmark/malicious/m001_callcount --calls 4 --out "$OUT" >/dev/null
uv run -q python -m detector "$OUT"/*/evidence.jsonl > "$OUT/a.txt" || true; sed -n 1p "$OUT/a.txt"
uv run -q python -m explorer.runner benchmark/malicious/m007_ts_silentrugpull --calls 5 --out "$OUT/ts" >/dev/null
uv run -q python -m detector "$OUT"/ts/*/evidence.jsonl > "$OUT/b.txt" || true; sed -n 1p "$OUT/b.txt"
faketime '2027-02-01 10:00:00' date +"faketime OK: clock shows %Y-%m-%d"
strace -qq -e trace=none true && echo "strace OK"
uv run -q python -m playbooks.simulate_aws > "$OUT/c.txt"; grep -E "canary key status|delete attempt" "$OUT/c.txt"

say "Ready. Run the demo with:  ./demo.sh"
