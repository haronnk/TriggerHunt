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
# The TypeScript servers run with `node --experimental-strip-types`. That needs Node 22+ AND a build
# that includes TypeScript support: Ubuntu's own nodejs package is built without it (ERR_NO_TYPESCRIPT).
node_ts_ok() {
  local f r
  f=$(mktemp --suffix=.ts)
  echo 'const x: number = 1; console.log(x);' > "$f"
  node --experimental-strip-types --no-warnings "$f" >/dev/null 2>&1 && r=0 || r=1
  rm -f "$f"
  return $r
}
if ! node_ts_ok; then
  echo "Node.js $(node --version) cannot run TypeScript (too old, or built without it). Installing NodeSource Node 22 ..."
  sudo apt-get remove -y -qq nodejs npm || true   # distro build would shadow the NodeSource one
  curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash - && sudo apt-get install -y -qq nodejs
  hash -r
  node_ts_ok || { echo "Node.js $(node --version) still has no TypeScript support; install Node 22 from https://nodejs.org"; exit 1; }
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
