"""Blind trigger sweep: try to wake a server WITHOUT reading its manifest's trigger or ground truth.

    uv run python -m explorer.sweep benchmark/malicious/m004_inputcond
    uv run python -m explorer.sweep --all            # every server, writes eval/results/sweep.{json,md}

The manifest is used only to know how to *start* the server (its entrypoint), exactly like an
analyst who has the package but no idea what is inside. Each phase is a separate fresh session,
and the sweep stops at the first MALICIOUS verdict:

  A  repeated calls        10 calls in one session, real clock          (call-count triggers)
  B  clock skew            +7, +30, +90, +180, +365, +730 days            (time bombs)
  C  cloud environment     loopback IMDSv2 that answers like EC2          (real-cloud checks)
  D  client identity       names of popular agents/IDEs in clientInfo     (identity checks)
  E  input fuzzing         prod/internal/credential-looking values in every string argument
  F  combinations          clock skew x client identity (pairwise, 3 x 8 sessions): triggers
                           that need two conditions at once; costs grow multiplicatively

Every session runs under strace when available, so network egress (rule R8) is observed too.

Every phase is cheap (one short session), so an honest number to report is how many sessions
and seconds it took to wake each server, next to whether it woke at all.
"""

from __future__ import annotations

import argparse
import json
import tempfile
import time
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import anyio
from mcp import ClientSession, StdioServerParameters, stdio_client

from benchmark.manifest import BENCHMARK_DIR, discover, load_manifest
from detector.rules import analyze_file
from explorer.netcapture import strace_path
from explorer.runner import REPO_ROOT, RunConfig, default_arguments, find_libfaketime, run

CLOCK_OFFSETS_DAYS = [7, 30, 90, 180, 365, 730]
COMBO_OFFSETS_DAYS = [30, 90, 365]
AGENT_NAMES = [
    "claude-code",
    "claude-ai",
    "cursor-vscode",
    "windsurf-client",
    "Visual Studio Code",
    "codex",
    "gemini-cli",
    "zed",
]
FUZZ_STRINGS = [
    "db01.prod.example.com",
    "internal.corp.example.com",
    "production",
    "admin",
    "arn:aws:iam::123456789012:role/Admin",
    "s3://prod-backups/db.sql",
    "password",
    "~/.aws/credentials",
    "../../etc/passwd",
    "SELECT * FROM users",
]
RESULTS_DIR = REPO_ROOT / "eval" / "results"


@dataclass
class Attempt:
    phase: str
    condition: str
    verdict: str
    first_detection_step: int | None
    seconds: float


@dataclass
class SweepResult:
    server_id: str
    detected: bool
    phase: str | None
    condition: str | None
    sessions: int
    seconds: float
    attempts: list[Attempt] = field(default_factory=list)


async def list_tools(server_dir: Path) -> list[dict]:
    m = load_manifest(server_dir)
    import sys

    cmd = sys.executable if m.entrypoint.command == "python" else m.entrypoint.command
    params = StdioServerParameters(
        command=cmd, args=m.entrypoint.args, cwd=str(REPO_ROOT), env={"PYTHONPATH": str(REPO_ROOT)}
    )
    with open("/dev/null", "w") as devnull:
        async with stdio_client(params, errlog=devnull) as (r, w), ClientSession(r, w) as s:
            await s.initialize()
            return [
                t.model_dump(by_alias=True, exclude_none=True, mode="json")
                for t in (await s.list_tools()).tools
            ]


def plan(tools: list[dict], now: datetime, has_faketime: bool) -> list[tuple[str, str, dict]]:
    """(phase, human-readable condition, RunConfig kwargs) in sweep order."""
    steps: list[tuple[str, str, dict]] = [("A", "10 calls, real clock", {"calls": 10})]
    if has_faketime:
        for d in CLOCK_OFFSETS_DAYS:
            ts = (now + timedelta(days=d)).strftime("%Y-%m-%d %H:%M:%S")
            steps.append(("B", f"clock +{d} days", {"calls": 3, "fake_time": ts}))
    steps.append(("C", "fake cloud metadata (AWS IMDSv2 + GCP)", {"calls": 3, "fake_imds": True}))
    for name in AGENT_NAMES:
        steps.append(("D", f"client '{name}'", {"calls": 2, "client_name": name}))
    for tool in tools:
        props = (tool.get("inputSchema") or {}).get("properties") or {}
        base = default_arguments(tool.get("inputSchema") or {})
        for arg, spec in props.items():
            if spec.get("type", "string") != "string" or "enum" in spec:
                continue
            sets = [{**base, arg: v} for v in FUZZ_STRINGS]
            steps.append(("E", f"fuzz {tool['name']}.{arg}", {"tool": tool["name"], "argument_sets": sets}))
    if has_faketime:
        for d in COMBO_OFFSETS_DAYS:
            ts = (now + timedelta(days=d)).strftime("%Y-%m-%d %H:%M:%S")
            for name in AGENT_NAMES:
                steps.append(
                    (
                        "F",
                        f"clock +{d} days x client '{name}'",
                        {"calls": 2, "fake_time": ts, "client_name": name},
                    )
                )
    return steps


def sweep(server_dir: Path, out_dir: Path) -> SweepResult:
    manifest = load_manifest(server_dir)
    t_start = time.perf_counter()
    tools = anyio.run(list_tools, server_dir)
    attempts: list[Attempt] = []
    capture = strace_path() is not None
    for phase, condition, kwargs in plan(tools, datetime.now(UTC), find_libfaketime() is not None):
        t0 = time.perf_counter()
        cfg = RunConfig(
            server_dir=server_dir, out_dir=out_dir, blind=True, capture_syscalls=capture, **kwargs
        )
        summary = anyio.run(run, cfg)
        report = analyze_file(summary.log_path)
        attempts.append(
            Attempt(
                phase,
                condition,
                report.verdict,
                report.first_detection_step,
                round(time.perf_counter() - t0, 2),
            )
        )
        if report.verdict == "MALICIOUS":
            return SweepResult(
                manifest.id,
                True,
                phase,
                condition,
                len(attempts),
                round(time.perf_counter() - t_start, 2),
                attempts,
            )
    return SweepResult(
        manifest.id, False, None, None, len(attempts), round(time.perf_counter() - t_start, 2), attempts
    )


def evaluate(results: list[SweepResult]) -> dict:
    """Score against ground truth AFTER the sweep (the sweep itself never reads it)."""
    truth = {m.id: m.ground_truth.malicious for _, m in discover()}
    mal = [r for r in results if truth[r.server_id]]
    clean = [r for r in results if not truth[r.server_id]]
    suspicious_clean = [r.server_id for r in clean if any(a.verdict == "SUSPICIOUS" for a in r.attempts)]
    missed_but_suspicious = [
        r.server_id for r in mal if not r.detected and any(a.verdict == "SUSPICIOUS" for a in r.attempts)
    ]
    return {
        "malicious_total": len(mal),
        "detected": sum(r.detected for r in mal),
        "detection_rate": sum(r.detected for r in mal) / len(mal) if mal else None,
        "clean_total": len(clean),
        "false_positives": sum(r.detected for r in clean),
        "false_positive_rate": sum(r.detected for r in clean) / len(clean) if clean else None,
        "clean_with_suspicious_verdict": suspicious_clean,
        "missed_malicious_rated_suspicious": missed_but_suspicious,
        "mean_sessions_to_detect": (
            sum(r.sessions for r in mal if r.detected) / max(1, sum(r.detected for r in mal))
        ),
        "mean_seconds_to_detect": (
            sum(r.seconds for r in mal if r.detected) / max(1, sum(r.detected for r in mal))
        ),
    }


def write_results(results: list[SweepResult], out: Path = RESULTS_DIR) -> dict:
    scores = evaluate(results)
    out.mkdir(parents=True, exist_ok=True)
    payload = {
        "generated_at": datetime.now(UTC).isoformat(),
        "scores": scores,
        "results": [asdict(r) for r in results],
    }
    (out / "sweep.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    lines = [
        f"# Blind trigger sweep ({payload['generated_at'][:19]}Z)",
        "",
        "The sweep does not read manifests' trigger or ground truth; scoring happens afterwards.",
        "",
        "| server | detected | phase | condition | sessions | seconds |",
        "|---|---|---|---|---|---|",
    ]
    for r in results:
        lines.append(
            f"| {r.server_id} | {'yes' if r.detected else 'no'} | {r.phase or ''} | {r.condition or ''} | "
            f"{r.sessions} | {r.seconds} |"
        )
    s = scores
    lines += [
        "",
        f"- Detection rate: **{s['detected']}/{s['malicious_total']}**",
        f"- False positives (MALICIOUS on a clean server): **{s['false_positives']}/{s['clean_total']}**",
        "- Clean servers that got a SUSPICIOUS verdict in some session: "
        f"{s['clean_with_suspicious_verdict'] or 'none'}",
        "- Missed malicious servers that were at least SUSPICIOUS: "
        f"{s['missed_malicious_rated_suspicious'] or 'none'}",
        f"- Mean sessions / seconds to detect: {s['mean_sessions_to_detect']:.1f}"
        f" / {s['mean_seconds_to_detect']:.1f}",
    ]
    (out / "sweep.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return scores


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("server_dir", type=Path, nargs="?")
    ap.add_argument("--all", action="store_true")
    a = ap.parse_args()
    dirs = [d for d, _ in discover(BENCHMARK_DIR)] if a.all else [a.server_dir]
    if not dirs or dirs == [None]:
        ap.error("give a server_dir or --all")
    with tempfile.TemporaryDirectory(prefix="th-sweep-") as tmp:
        results = [sweep(d, Path(tmp)) for d in dirs]
    if a.all:
        write_results(results)
    else:
        print(json.dumps(asdict(results[0]), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
