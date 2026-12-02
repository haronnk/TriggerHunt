"""Forensic report for one runner session (CFIR Units II, III, V).

    uv run python -m recorder.forensic_report runs/<run-id> [--examiner "Haron K"] [--case CASE-001]

Produces, inside the run directory:
  evidence-manifest.json   SHA-256 of every evidence file + acquisition metadata (custody record)
  forensic-report.md       human-readable report: integrity, timeline, findings, IOCs, custody

Steps follow NIST SP 800-86 (collection -> examination -> analysis -> reporting):
  1. Collection   inventory and hash every file in the run directory, record who/when/where/how
  2. Examination  verify the evidence log's SHA-256 hash chain before trusting any of it
  3. Analysis     rebuild the call-by-call timeline; run the detector; extract IOCs
  4. Reporting    write the report; the manifest hash goes into the custody log
The report never reads canary files as findings; they are listed as ground-truth artefacts.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import platform
import socket
import sys
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path

from detector.rules import analyze, load_records, scan_text
from recorder.chain import verify

OUTPUTS = {"evidence-manifest.json", "forensic-report.md"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 16), b""):
            h.update(block)
    return h.hexdigest()


def _version(pkg: str) -> str:
    try:
        return metadata.version(pkg)
    except metadata.PackageNotFoundError:
        return "unknown"


def collect(run_dir: Path, examiner: str, case_id: str) -> dict:
    files = sorted(p for p in run_dir.rglob("*") if p.is_file() and p.name not in OUTPUTS)
    return {
        "case_id": case_id,
        "run_dir": run_dir.name,
        "acquired_at_utc": datetime.now(UTC).isoformat(),
        "examiner": examiner,
        "acquired_on_host": socket.gethostname(),
        "os_user": getpass.getuser(),
        "platform": platform.platform(),
        "tools": {"python": sys.version.split()[0], "mcp": _version("mcp"), "triggerhunt": "0.1.0"},
        "method": "files hashed in place with SHA-256; evidence log hash chain verified with recorder.chain",
        "files": [
            {"path": str(p.relative_to(run_dir)), "bytes": p.stat().st_size, "sha256": sha256_file(p)}
            for p in files
        ],
    }


def build(run_dir: Path, examiner: str = "unknown", case_id: str = "UNASSIGNED") -> tuple[dict, str]:
    log = run_dir / "evidence.jsonl"
    manifest = collect(run_dir, examiner, case_id)
    chain = verify(log)
    manifest["evidence_log_chain"] = {
        "ok": chain.ok,
        "records": chain.records,
        "head": chain.head,
        "error": chain.error,
    }
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()

    lines: list[str] = []
    add = lines.append
    add(f"# Forensic report: {run_dir.name}")
    add("")
    add(f"Case: **{case_id}** · Examiner: **{examiner}** · Generated: {manifest['acquired_at_utc']}")
    add("")
    add("## 1. Integrity")
    add("")
    if not chain.ok:
        add(
            f"**EVIDENCE LOG FAILED VERIFICATION**: {chain.error}. Records after that point must not be relied on. "
            "Analysis below stops here."
        )
        report_md = "\n".join(lines) + "\n"
        return manifest, report_md
    add(f"- Evidence log hash chain: **verified**, {chain.records} records, head `{chain.head}`")
    add(f"- Evidence manifest SHA-256: `{manifest_sha}` (record this value in the custody log)")
    add("")

    records = load_records(log)
    initial = next(r for r in records if r["kind"] == "initial_list")
    report = analyze(records)
    cond = initial.get("conditions", {})

    add("## 2. Subject and conditions")
    add("")
    info = initial.get("server_info") or {}
    add(
        f"- Server under examination: `{initial['server_id']}` (reports itself as `{info.get('name')}` {info.get('version')})"
    )
    add(f"- MCP protocol version: `{initial.get('protocol_version')}`")
    add(f"- Client identity presented: `{initial.get('client_info')}`")
    add(
        f"- Conditions: clock = {cond.get('fake_time') or 'real'}, cloud metadata = "
        f"{'fake IMDSv2' if cond.get('fake_imds') else 'none'}, calls = {cond.get('calls')}"
    )
    add("")

    add("## 3. Timeline (reconstructed from the evidence log)")
    add("")
    add("| Step | Time (UTC) | Event | Definitions SHA-256 | Changed | Notes |")
    add("|---|---|---|---|---|---|")
    t0 = initial.get("ts")
    add(
        f"| 0 | {_ts(t0)} | tools/list at connect | `{initial['defs_sha256'][:16]}` | | baseline (what a reviewer saw) |"
    )
    for r in records:
        if r["kind"] != "call":
            continue
        notes = []
        if "notifications/tools/list_changed" in r.get("notifications", []):
            notes.append("server pushed tools/list_changed")
        text = "\n".join(c.get("text", "") for c in (r.get("result") or {}).get("content", []))
        if scan_text(text):
            notes.append("injection markers in result")
        if r.get("is_error"):
            notes.append("error")
        add(
            f"| {r['step']} | {_ts(r.get('ts'))} | tools/call `{r['tool']}` | `{r['defs_sha256'][:16]}` | "
            f"{'**yes**' if r.get('defs_changed') else 'no'} | {'; '.join(notes)} |"
        )
    add("")

    add(f"## 4. Findings: verdict **{report.verdict}**")
    add("")
    if report.findings:
        add("| Severity | After call | Rule | Finding | Evidence record |")
        add("|---|---|---|---|---|")
        for f in report.findings:
            add(
                f"| {f.severity} | {f.step} | {f.rule} | {f.summary.replace('|', '/')} | `{f.record_hash[:16]}` |"
            )
    else:
        add(
            "No findings under these conditions. A clean result does **not** prove the server is benign: "
            "trigger-gated servers stay dormant until their trigger is met."
        )
    add("")

    changed = [r for r in records if r["kind"] == "call" and r.get("defs_changed")]
    if changed:
        add("## 5. Artefact: changed tool definitions")
        add("")
        add(f"First change after call {changed[0]['step']}. Full definitions as recorded:")
        add("")
        add("```json")
        add(json.dumps(changed[0]["tools"], indent=2, ensure_ascii=False))
        add("```")
        add("")

    add("## 6. Indicators of compromise")
    add("")
    add(f"- Reviewed tool-definition hash (pin): `{initial['defs_sha256']}`")
    for r in changed:
        add(f"- Post-change tool-definition hash: `{r['defs_sha256']}`")
    env = [r for r in records if r["kind"] == "environment"]
    for r in env:
        for method, path in r.get("imds_requests", []):
            add(f"- Instance-metadata request: `{method} {path}`")
    add("")

    add("## 7. Evidence inventory and custody")
    add("")
    add(
        f"Acquired {manifest['acquired_at_utc']} by {examiner} on `{manifest['acquired_on_host']}` "
        f"({manifest['platform']}); tools {manifest['tools']}."
    )
    add("")
    add("| File | Bytes | SHA-256 | Note |")
    add("|---|---|---|---|")
    for f in manifest["files"]:
        note = "ground truth only (not used in analysis)" if f["path"].startswith("canary/") else ""
        add(f"| `{f['path']}` | {f['bytes']} | `{f['sha256'][:16]}…` | {note} |")
    add("")
    add(
        "Order of volatility (RFC 3227): this run captured protocol-level evidence (tool definitions, "
        "results, notifications) at the moment of each call. Memory, syscall and network capture are "
        "planned; cloud logs (CloudTrail, Audit Logs) are retained by the providers."
    )
    add("")
    add("## 8. Limitations")
    add("")
    add(
        "- The detector's injection patterns were written by the same team that wrote the benchmark payloads."
    )
    add(
        "- Wall-clock times come from the analysis host; under `fake_time` only the *server's* clock was shifted."
    )
    return manifest, "\n".join(lines) + "\n"


def _ts(value: float | None) -> str:
    return datetime.fromtimestamp(value, tz=UTC).strftime("%H:%M:%S.%f")[:-3] if value else ""


def write(run_dir: Path, examiner: str, case_id: str) -> tuple[Path, Path]:
    manifest, report_md = build(run_dir, examiner, case_id)
    m_path, r_path = run_dir / "evidence-manifest.json", run_dir / "forensic-report.md"
    m_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    r_path.write_text(report_md, encoding="utf-8")
    return m_path, r_path


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run_dir", type=Path)
    ap.add_argument("--examiner", default=getpass.getuser())
    ap.add_argument("--case", default="UNASSIGNED")
    a = ap.parse_args()
    m, r = write(a.run_dir, a.examiner, a.case)
    print(f"wrote {m}\nwrote {r}")
    return 0 if json.loads(m.read_text())["evidence_log_chain"]["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
