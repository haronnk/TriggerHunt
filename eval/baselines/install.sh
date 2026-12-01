#!/usr/bin/env bash
# Install the two baseline scanners into an isolated, git-ignored tools dir (default: ./.tools).
# They are third-party code: keep them out of the project venv and never give them cloud creds.
set -euo pipefail
TOOLS="${TRIGGERHUNT_TOOLS_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/.tools}"
CISCO_VERSION="4.8.8"      # cisco-ai-mcp-scanner (PyPI)
SHIELD_VERSION="1.0.4"     # mcp-shield (npm)

mkdir -p "$TOOLS/cisco" "$TOOLS/shield"
( cd "$TOOLS/cisco" && uv venv -q -p 3.12 && uv pip install -q "cisco-ai-mcp-scanner==$CISCO_VERSION" )
( cd "$TOOLS/shield" && [ -f package.json ] || npm init -y >/dev/null; \
  cd "$TOOLS/shield" && npm install --no-audit --no-fund --silent "mcp-shield@$SHIELD_VERSION" )
echo "installed into $TOOLS"
