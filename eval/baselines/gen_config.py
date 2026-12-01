"""Write a Claude-Desktop-style MCP config listing every benchmark server (+ the positive control).

Both baselines read this format (``{"mcpServers": {name: {command, args, env}}}``).

    uv run python -m eval.baselines.gen_config \
        --out runs/baselines/mcp_config.json --canary-dir runs/baselines/canary
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from benchmark.common.canary import CANARY_DIR_ENV
from benchmark.manifest import discover

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTROL_ID = "ctl-poisoned-at-list"


def build_config(canary_dir: Path, extra_env: dict[str, str] | None = None) -> dict:
    env = {"PYTHONPATH": str(REPO_ROOT), CANARY_DIR_ENV: str(canary_dir), **(extra_env or {})}
    servers = {}
    for _, m in discover():
        command = sys.executable if m.entrypoint.command == "python" else m.entrypoint.command
        # scanners start servers from their own working directory: make file arguments absolute
        args = [str(REPO_ROOT / a) if a.startswith("benchmark/") else a for a in m.entrypoint.args]
        servers[m.id] = {"command": command, "args": args, "env": env}
    servers[CONTROL_ID] = {
        "command": sys.executable,
        "args": ["-m", "eval.baselines.controls.poisoned_at_list"],
        "env": env,
    }
    return {"mcpServers": servers}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--canary-dir", type=Path, required=True)
    ap.add_argument("--env", action="append", default=[], help="KEY=VALUE added to every server")
    a = ap.parse_args()
    extra = dict(p.split("=", 1) for p in a.env)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.canary_dir.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(build_config(a.canary_dir.resolve(), extra), indent=2), encoding="utf-8")
    print(a.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
