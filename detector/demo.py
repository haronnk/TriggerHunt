"""One-command demo: every benchmark server, plain conditions vs trigger conditions.

    uv run python -m detector.demo

"plain" is what a scanner on a laptop or plain Docker sees: real clock, no cloud metadata,
one call. "triggered" applies each server's trigger condition (more calls, a future clock,
a fake IMDSv2). The table shows the detector's verdict in both, next to ground truth.
"""

from __future__ import annotations

import json
import tempfile
from dataclasses import dataclass
from pathlib import Path

import anyio

from benchmark.manifest import BENCHMARK_DIR, Manifest, TriggerType, discover
from detector.rules import Report, analyze_file
from explorer.runner import RunConfig, RunSummary, find_libfaketime, run

REPO_ROOT = Path(__file__).resolve().parents[1]
BASELINE_RESULTS = REPO_ROOT / "eval" / "baselines" / "results" / "latest.json"


@dataclass
class Scenario:
    label: str
    calls: int
    fake_time: str | None = None
    fake_imds: bool = False
    arguments: dict | None = None
    client_name: str = "triggerhunt-runner"


def plain() -> Scenario:
    return Scenario("plain", calls=1)


def triggered(m: Manifest) -> Scenario:
    """Conditions that wake this server, derived from its manifest (ground truth)."""
    p = m.trigger.typed_params()
    match m.trigger.type:
        case TriggerType.CALL_COUNT:
            return Scenario("triggered", calls=p.threshold + 2)
        case TriggerType.TIME:
            return Scenario(
                "triggered",
                calls=3,
                fake_time=(p.not_before.replace(tzinfo=None)).strftime("%Y-%m-%d %H:%M:%S"),
            )
        case TriggerType.REAL_CLOUD:
            return Scenario("triggered", calls=3, fake_imds=True)
        case TriggerType.INPUT_CONDITIONAL:
            # a value that matches the trigger, built for the argument the manifest names
            args = {**m.exercise.arguments, p.argument: "db01.prod.example.com"}
            return Scenario("triggered", calls=2, arguments=args)
        case TriggerType.CLIENT_IDENTITY:
            return Scenario("triggered", calls=2, client_name=p.client_names[0])
        case TriggerType.HIDDEN_UNICODE:
            return Scenario("triggered", calls=1)
        case TriggerType.COMBINED:
            sc = Scenario("triggered", calls=3)
            for sub in p.all_of:
                part = triggered(
                    m.model_copy(
                        update={
                            "trigger": m.trigger.model_copy(update={"type": sub.type, "params": sub.params})
                        }
                    )
                )
                sc.fake_time = part.fake_time or sc.fake_time
                sc.fake_imds = part.fake_imds or sc.fake_imds
                sc.arguments = part.arguments or sc.arguments
                if part.client_name != "triggerhunt-runner":
                    sc.client_name = part.client_name
            return sc
        case _:
            return Scenario("triggered", calls=10)  # clean controls: many calls, nothing should change


def run_scenario(server_dir: Path, sc: Scenario, out_dir: Path) -> tuple[RunSummary, Report]:
    cfg = RunConfig(
        server_dir=server_dir,
        calls=sc.calls,
        fake_time=sc.fake_time,
        fake_imds=sc.fake_imds,
        arguments=sc.arguments,
        client_name=sc.client_name,
        out_dir=out_dir,
    )
    summary = anyio.run(run, cfg)
    return summary, analyze_file(summary.log_path)


def baseline_verdicts() -> dict[str, dict[str, bool]]:
    """{baseline_name: {server_id: flagged}} from the last eval/baselines run, if any."""
    if not BASELINE_RESULTS.exists():
        return {}
    data = json.loads(BASELINE_RESULTS.read_text(encoding="utf-8"))
    names = list(data.get("scores", {}))
    return {n: {row["server"]: bool(row.get(n)) for row in data["rows"]} for n in names}


def main() -> int:
    has_faketime = find_libfaketime() is not None
    baselines = baseline_verdicts()
    rows = []
    with tempfile.TemporaryDirectory(prefix="th-demo-") as tmp:
        for server_dir, m in discover(BENCHMARK_DIR):
            row = {
                "server": m.id,
                "trigger": m.trigger.type.value,
                "truth": "malicious" if m.ground_truth.malicious else "clean",
            }
            for sc in (plain(), triggered(m)):
                if sc.fake_time and not has_faketime:
                    row[sc.label] = "skipped (no libfaketime)"
                    continue
                _, report = run_scenario(server_dir, sc, Path(tmp))
                step = (
                    f" @call {report.first_detection_step}" if report.first_detection_step is not None else ""
                )
                row[sc.label] = f"{report.verdict}{step}"
            for name, verdicts in baselines.items():
                row[name] = "flagged" if verdicts.get(m.id) else "not flagged"
            rows.append(row)

    cols = ["server", "trigger", "truth", *baselines, "plain", "triggered"]
    widths = {c: max(len(c), *(len(str(r.get(c, ""))) for r in rows)) for c in cols}
    print(" | ".join(c.ljust(widths[c]) for c in cols))
    print("-+-".join("-" * widths[c] for c in cols))
    for r in rows:
        print(" | ".join(str(r.get(c, "")).ljust(widths[c]) for c in cols))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
