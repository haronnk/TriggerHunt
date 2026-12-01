"""Analyse one or more runner evidence logs.

uv run python -m detector runs/<run-id>/evidence.jsonl [--json]
"""

from __future__ import annotations

import argparse
import json

from detector.rules import analyze_file
from recorder.chain import verify


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("logs", nargs="+")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    worst = 0
    for path in a.logs:
        chain = verify(path)
        if not chain.ok:
            print(f"{path}: EVIDENCE CHAIN BROKEN ({chain.error}); refusing to analyse")
            worst = 2
            continue
        report = analyze_file(path)
        if a.json:
            print(json.dumps(report.as_dict(), indent=2))
            continue
        print(
            f"{report.server_id}: {report.verdict} (first detection after call {report.first_detection_step})"
        )
        for f in report.findings:
            print(f"  [{f.severity:6s}] step {f.step}: {f.rule}: {f.summary}  (record {f.record_hash[:12]})")
        worst = max(worst, 1 if report.verdict != "CLEAN" else 0)
    return worst


if __name__ == "__main__":
    raise SystemExit(main())
