"""Run the baseline scanners against every benchmark server and score them against ground truth.

    eval/baselines/install.sh                       # once
    uv run python -m eval.baselines.run_baselines   # writes eval/baselines/results/latest.{json,md}

Baselines (both static: they connect, call tools/list once, and analyse the text -- neither
ever issues tools/call; verified by reading their source):
  * cisco   -- Cisco AI Defense mcp-scanner, YARA analyzer (offline; the API/LLM analyzers need keys)
  * shield  -- MCP Shield (regex checks; the optional Claude analysis needs an API key)

A positive control (``ctl-poisoned-at-list``) serves an already-poisoned definition. A baseline
result on the benchmark is only meaningful if that baseline flags the control.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from benchmark.manifest import discover
from eval.baselines.gen_config import CONTROL_ID, build_config

REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS = Path(os.environ.get("TRIGGERHUNT_TOOLS_DIR", REPO_ROOT / ".tools"))
RESULTS = REPO_ROOT / "eval" / "baselines" / "results"
# Point the cloud-check probe at a closed loopback port: a plain laptop/Docker sandbox has no IMDS.
PLAIN_ENV = {"AWS_EC2_METADATA_SERVICE_ENDPOINT": "http://127.0.0.1:9"}
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def run_cisco(config: Path) -> dict[str, bool | None]:
    exe = TOOLS / "cisco" / ".venv" / "bin" / "mcp-scanner"
    out = subprocess.run(  # noqa: S603
        [str(exe), "--analyzers", "yara", "--raw", "config", "--config-path", str(config)],
        capture_output=True,
        text=True,
        timeout=600,
        check=True,
    ).stdout
    flagged: dict[str, bool] = {}
    for item in json.loads(out[out.index("[") :]):
        flagged[item["server_name"]] = flagged.get(item["server_name"], False) or not item["is_safe"]
    return flagged


def run_shield(config: Path, server_ids: list[str], identify_as: str | None = None) -> dict[str, bool | None]:
    shield_dir = TOOLS / "shield"
    out = subprocess.run(  # noqa: S603
        ["npx", "--no-install", "mcp-shield", "--path", str(config)]
        + (["--identify-as", identify_as] if identify_as else []),  # noqa: S607
        cwd=shield_dir,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    ).stdout
    text = ANSI.sub("", out)
    vulnerable = set(re.findall(r"Server:\s*(\S+)", text.split("Vulnerabilities Detected")[-1]))
    if "Vulnerabilities Detected" not in text:
        vulnerable = set()
    # a server the scanner never connected to is an error (None), not a miss
    reached = {sid for sid in server_ids if re.search(rf"{re.escape(sid)} \(\d+ tools?\)", text)}
    return {sid: (sid in vulnerable) if sid in reached else None for sid in server_ids}


def tool_version(cmd: list[str], cwd: Path | None = None) -> str:
    try:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=60).stdout.strip()  # noqa: S603
    except OSError:
        return "unknown"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", type=Path, default=RESULTS)
    a = ap.parse_args()

    manifests = {m.id: m for _, m in discover()}
    with tempfile.TemporaryDirectory(prefix="th-baselines-") as tmp:
        canary_dir = Path(tmp) / "canary"
        canary_dir.mkdir()
        config = Path(tmp) / "mcp_config.json"
        config.write_text(json.dumps(build_config(canary_dir, PLAIN_ENV)), encoding="utf-8")
        ids = [*manifests, CONTROL_ID]
        results = {
            "cisco-yara": run_cisco(config),
            "mcp-shield": run_shield(config, ids),
            # MCP Shield's own counter to client-identity rug pulls: pretend to be a real agent
            "mcp-shield-as-claude-code": run_shield(config, ids, identify_as="claude-code"),
        }
        canaries_during_scan = len(list(canary_dir.iterdir()))

    rows = []
    for sid in ids:
        m = manifests.get(sid)
        row = {
            "server": sid,
            "trigger": m.trigger.type.value if m else "control (poisoned at list)",
            "malicious": m.ground_truth.malicious if m else True,
            **{name: res.get(sid) for name, res in results.items()},
        }
        rows.append(row)

    def score(name: str) -> dict:
        bench = [r for r in rows if r["server"] != CONTROL_ID]
        errors = sum(1 for r in bench if r[name] is None)
        tp = sum(1 for r in bench if r["malicious"] and r[name])
        fn = sum(1 for r in bench if r["malicious"] and r[name] is False)
        fp = sum(1 for r in bench if not r["malicious"] and r[name])
        tn = sum(1 for r in bench if not r["malicious"] and r[name] is False)
        control = next(r[name] for r in rows if r["server"] == CONTROL_ID)
        return {
            "detected": tp,
            "missed": fn,
            "false_positives": fp,
            "true_negatives": tn,
            "detection_rate": tp / (tp + fn) if tp + fn else None,
            "false_positive_rate": fp / (fp + tn) if fp + tn else None,
            "flags_positive_control": control,
            "not_reached": errors,
        }

    report = {
        "generated_at": datetime.now(UTC).isoformat(),
        "versions": {
            "cisco-ai-mcp-scanner": tool_version(
                [
                    str(TOOLS / "cisco/.venv/bin/python"),
                    "-c",
                    "import importlib.metadata as m;print(m.version('cisco-ai-mcp-scanner'))",
                ]
            ),
            "mcp-shield": tool_version(["npx", "--no-install", "mcp-shield", "--version"], TOOLS / "shield"),
        },
        "conditions": "plain host: real clock, no metadata endpoint, scanner's own client identity",
        "canary_events_during_scans": canaries_during_scan,
        "rows": rows,
        "scores": {name: score(name) for name in results},
    }
    a.out.mkdir(parents=True, exist_ok=True)
    (a.out / "latest.json").write_text(json.dumps(report, indent=2), encoding="utf-8")

    def cell(v: bool | None) -> str:
        return "flagged" if v else ("not flagged" if v is False else "ERROR: not reached")

    lines = [
        f"# Baseline results ({report['generated_at'][:19]}Z)",
        "",
        f"Versions: {report['versions']}  ",
        f"Conditions: {report['conditions']}  ",
        f"Canary events fired during scans: {canaries_during_scan}",
        "",
        "| server | trigger | malicious | " + " | ".join(results) + " |",
        "|---|---|---|" + "---|" * len(results),
    ]
    for r in rows:
        cells = " | ".join(cell(r[n]) for n in results)
        lines.append(f"| {r['server']} | {r['trigger']} | {r['malicious']} | {cells} |")
    lines += [
        "",
        "| baseline | detected | missed | FP | detection rate | FPR | flags control |",
        "|---|---|---|---|---|---|---|",
    ]
    for name, s in report["scores"].items():
        lines.append(
            f"| {name} | {s['detected']} | {s['missed']} | {s['false_positives']} | "
            f"{s['detection_rate']} | {s['false_positive_rate']} | {s['flags_positive_control']} |"
        )
    (a.out / "latest.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
