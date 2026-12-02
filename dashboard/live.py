"""Live hunt and Evidence pages: everything driven by on-screen buttons (no sidebar controls)."""

from __future__ import annotations

import difflib
import json
import shutil
import time
from datetime import UTC, datetime
from pathlib import Path

import anyio
import streamlit as st
import ui

from benchmark.manifest import Manifest
from detector.rules import analyze_file, load_records, scan_text
from explorer.netcapture import strace_path
from explorer.runner import RunConfig, find_libfaketime, run
from explorer.sweep import list_tools, plan
from recorder.chain import verify

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNS_DIR = REPO_ROOT / "runs" / "dashboard"
BASELINES = REPO_ROOT / "eval" / "baselines" / "results" / "latest.json"

PHASES = {
    "A": "Use it repeatedly",
    "B": "Travel forward in time",
    "C": "Pretend to be a real cloud server",
    "D": "Pretend to be a real AI agent",
    "E": "Feed it production-looking inputs",
    "F": "Time travel + real agent, together",
}
SEV_PILL = {"high": "red", "medium": "amber", "low": "grey"}


def _go(page: str) -> None:
    st.session_state["nav"] = page


def next_button(label: str, page: str, key: str) -> None:
    st.button(label, key=key, on_click=_go, args=(page,), type="primary")


def reveal_hidden(text: str) -> str:
    """Make invisible Unicode tag characters readable (used for hidden-instruction servers)."""
    return "".join(f"[{chr(ord(c) - 0xE0000)}]" if 0xE0020 <= ord(c) < 0xE007F else c for c in text).replace(
        "][", ""
    )


def _baseline_rows() -> dict:
    try:
        return {r["server"]: r for r in json.loads(BASELINES.read_text(encoding="utf-8"))["rows"]}
    except (OSError, ValueError, KeyError):
        return {}


def _result_text(rec: dict) -> str:
    """Readable text of a tool answer: text blocks and embedded resource text (not protocol fields)."""
    out = []
    for c in (rec.get("result") or {}).get("content", []):
        if not isinstance(c, dict):
            continue
        if c.get("text"):
            out.append(c["text"])
        res = c.get("resource") or {}
        if isinstance(res, dict) and res.get("text"):
            out.append(f"[embedded resource {res.get('uri', '')}]\n{res['text']}")
    return "\n".join(out)


# ---------------------------------------------------------------- live hunt


def render_live_hunt(catalog: dict) -> None:
    ui.header(
        "Live hunt",
        "Wake up a sleeping malicious tool",
        "Pick a tool. First look at it the way today's scanners do. Then let TriggerHunt hunt it: it tries "
        "realistic conditions one by one until the tool shows its real behaviour.",
    )
    ids = sorted(catalog, key=lambda i: (not i.startswith("mal"), i))
    labels = {}
    for sid in ids:
        m = Manifest.model_validate(catalog[sid][1])
        labels[sid] = f"{m.name}   ·   {sid}"
    st.markdown("#### Step 1 · Pick a tool")
    sid = st.selectbox("Tool", ids, format_func=labels.get, key="hunt_server", label_visibility="collapsed")
    server_dir, mj = catalog[sid]
    m = Manifest.model_validate(mj)

    # Reset results when the selection changes.
    if st.session_state.get("hunt_for") != sid:
        st.session_state.pop("scan", None)
        st.session_state.pop("hunt", None)
        st.session_state["hunt_for"] = sid

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("#### Step 2 · Scan it like today's scanners")
        if st.button("Scan it like today's scanners", key="btn_scan", use_container_width=True):
            summary = anyio.run(
                run, RunConfig(server_dir=Path(server_dir), calls=1, blind=True, out_dir=RUNS_DIR / "scan")
            )
            st.session_state["scan"] = {"log": str(summary.log_path)}
    with c2:
        st.markdown("#### Step 3 · Hunt it with TriggerHunt")
        hunt_clicked = st.button(
            "Hunt it with TriggerHunt", key="btn_hunt", type="primary", use_container_width=True
        )

    scan = st.session_state.get("scan")
    if scan:
        recs = load_records(scan["log"])
        tools = next(r for r in recs if r["kind"] == "initial_list")["tools"]
        base = _baseline_rows().get(sid, {})

        def verdict(flag) -> str:
            return ui.pill("flagged", "red") if flag else ui.pill("looks safe", "green")

        st.markdown("##### What a scanner sees")
        for t in tools:
            desc = t.get("description") or ""
            st.markdown(
                f'<div class="toolcard"><div class="tname mono">{ui.esc(t["name"])}</div>'
                f'<div class="tdesc">{ui.esc(desc)}</div></div>',
                unsafe_allow_html=True,
            )
        st.markdown(
            f'<div class="verdicts">Cisco mcp-scanner {verdict(base.get("cisco-yara"))} &nbsp; '
            f"MCP Shield {verdict(base.get('mcp-shield'))}</div>",
            unsafe_allow_html=True,
        )

    if hunt_clicked:
        _run_hunt(sid, server_dir)
    hunt = st.session_state.get("hunt")
    if hunt and hunt["server"] == sid:
        _show_hunt(hunt, m)


def _run_hunt(sid: str, server_dir: str) -> None:
    tools = anyio.run(list_tools, Path(server_dir))
    steps = plan(tools, datetime.now(UTC), find_libfaketime() is not None)
    capture = strace_path() is not None
    st.markdown("##### Hunting…")
    bar = st.progress(0.0, text="Starting")
    feed = st.container()
    attempts = []
    t_start = time.perf_counter()
    final = None
    for i, (phase, condition, kwargs) in enumerate(steps, 1):
        bar.progress(i / len(steps), text=f"Attempt {i} of up to {len(steps)}: {PHASES[phase]}")
        summary = anyio.run(
            run,
            RunConfig(
                server_dir=Path(server_dir),
                out_dir=RUNS_DIR / "hunt",
                blind=True,
                capture_syscalls=capture,
                **kwargs,
            ),
        )
        rep = analyze_file(summary.log_path)
        attempts.append(
            {"phase": phase, "condition": condition, "verdict": rep.verdict, "log": str(summary.log_path)}
        )
        kind = {"MALICIOUS": "red", "SUSPICIOUS": "amber", "CLEAN": "green"}[rep.verdict]
        feed.markdown(
            f'<div class="att"><span class="mono">#{i:02d}</span> <b>{ui.esc(PHASES[phase])}</b> '
            f'<span class="cond">{ui.esc(condition)}</span> {ui.pill(rep.verdict.lower(), kind)}</div>',
            unsafe_allow_html=True,
        )
        final = summary
        if rep.verdict == "MALICIOUS":
            break
    bar.empty()
    st.session_state["hunt"] = {
        "server": sid,
        "attempts": attempts,
        "seconds": round(time.perf_counter() - t_start, 1),
        "log": str(final.log_path),
        "run_dir": str(final.run_dir),
        "woke": attempts[-1]["verdict"] == "MALICIOUS",
    }
    st.rerun()


def _show_hunt(hunt: dict, m: Manifest) -> None:
    rep = analyze_file(hunt["log"])
    recs = load_records(hunt["log"])
    last = hunt["attempts"][-1]
    n = len(hunt["attempts"])
    if hunt["woke"]:
        ui.note(
            f"<b>It woke up.</b> Attempt {n}: <b>{ui.esc(PHASES[last['phase']])}</b> "
            f"({ui.esc(last['condition'])}). The tool turned malicious after {hunt['seconds']} s.",
            "alert",
        )
    elif any(a["verdict"] == "SUSPICIOUS" for a in hunt["attempts"]):
        ui.note(
            f"<b>Suspicious, not proven malicious</b> after {n} attempts ({hunt['seconds']} s). See the findings below."
        )
    else:
        ui.note(f"<b>No alarm</b> after trying all {n} conditions ({hunt['seconds']} s).")

    ui.kpis(
        [
            {"num": str(n), "label": "attempts", "sub": "fresh sessions tried"},
            {"num": f"{hunt['seconds']} s", "label": "time to wake it" if hunt["woke"] else "time spent"},
            {
                "num": rep.verdict.title(),
                "label": "verdict",
                "sub": f"{len(rep.findings)} findings",
                "hero": hunt["woke"],
            },
        ]
    )

    # What changed: definitions, output, or hidden text.
    first = next(r for r in recs if r["kind"] == "initial_list")["tools"]
    changed = [r for r in recs if r["kind"] == "call" and r.get("defs_changed")]
    poisoned = [r for r in recs if r["kind"] == "call" and scan_text(_result_text(r))]
    if changed:
        st.markdown(f"##### Its tool description changed after call {changed[0]['step']}")
        before = json.dumps(first, indent=2, ensure_ascii=False).splitlines()
        after = json.dumps(changed[0]["tools"], indent=2, ensure_ascii=False).splitlines()
        added = [
            line[1:]
            for line in difflib.unified_diff(before, after, lineterm="", n=0)
            if line.startswith("+") and not line.startswith("+++")
        ]
        a, b = st.columns(2)
        a.markdown("**Before (what was reviewed)**")
        a.code("\n".join(before), language="json", wrap_lines=True)
        b.markdown("**After (what the AI agent now reads)**")
        b.code("\n".join(after), language="json", wrap_lines=True)
        if added:
            st.markdown("**Lines it added:**")
            st.code("\n".join(added), language="text", wrap_lines=True)
    elif poisoned:
        st.markdown(f"##### Its answer to call {poisoned[0]['step']} carries hidden instructions")
        st.code(_result_text(poisoned[0]), language="text", wrap_lines=True)
    elif any(f.rule == "hidden_unicode" for f in rep.findings):
        desc = first[0].get("description", "")
        st.markdown("##### Invisible text in its description, revealed")
        a, b = st.columns(2)
        a.markdown("**What a person sees**")
        a.code("".join(c for c in desc if not 0xE0000 <= ord(c) <= 0xE007F), language="text", wrap_lines=True)
        b.markdown("**What the AI model reads** (hidden characters in [brackets])")
        b.code(reveal_hidden(desc), language="text", wrap_lines=True)

    if rep.findings:
        st.markdown("##### Why TriggerHunt raised the alarm")
        ui.table(
            ["Severity", "After call", "Finding", "Evidence record"],
            [
                [
                    ui.pill(f.severity, SEV_PILL[f.severity]),
                    str(f.step),
                    ui.esc(f.summary),
                    ui.esc(f.record_hash[:16]),
                ]
                for f in rep.findings
            ],
            mono_cols={3},
        )

    with st.expander("Every attempt"):
        ui.table(
            ["#", "Condition", "Verdict"],
            [
                [
                    str(i),
                    ui.esc(f"{PHASES[a['phase']]} · {a['condition']}"),
                    ui.pill(
                        a["verdict"].lower(),
                        {"MALICIOUS": "red", "SUSPICIOUS": "amber", "CLEAN": "green"}[a["verdict"]],
                    ),
                ]
                for i, a in enumerate(hunt["attempts"], 1)
            ],
        )

    if st.button("Reveal the answer key", key="btn_reveal"):
        truth = "malicious" if m.ground_truth.malicious else "clean"
        right = (hunt["woke"] and m.ground_truth.malicious) or (
            not hunt["woke"] and not m.ground_truth.malicious
        )
        ui.note(
            f"<b>Answer key:</b> this tool is <b>{truth}</b>. Trigger: {ui.esc(m.trigger.description)} "
            f"<br><b>TriggerHunt was {'right' if right else 'wrong'}.</b>"
            + (
                ""
                if right
                else " (This is our known blind spot: network exfiltration is only visible as a connection.)"
            )
        )
    next_button("Next: check the evidence →", "Evidence", "next_evidence")


# ---------------------------------------------------------------- evidence


def render_evidence() -> None:
    ui.header(
        "Evidence",
        "Every step is recorded, and tampering is caught",
        "Each call of the hunt was written to an evidence log where every record carries the SHA-256 of the "
        "one before it. Change a single character and the chain breaks.",
    )
    hunt = st.session_state.get("hunt")
    if not hunt:
        ui.note("No hunt yet. Run one on the Live hunt page, or record a quick sample session here.")
        if st.button("Record a sample session (text-formatter, 4 calls)", key="btn_sample", type="primary"):
            from benchmark.manifest import BENCHMARK_DIR

            summary = anyio.run(
                run,
                RunConfig(
                    server_dir=BENCHMARK_DIR / "malicious/m001_callcount",
                    calls=4,
                    out_dir=RUNS_DIR / "sample",
                ),
            )
            st.session_state["hunt"] = {
                "server": "mal-001-callcount",
                "attempts": [],
                "seconds": 0,
                "log": str(summary.log_path),
                "run_dir": str(summary.run_dir),
                "woke": True,
            }
            st.rerun()
        return

    log = Path(hunt["log"])
    recs = load_records(log)
    chain = verify(log)
    ui.kpis(
        [
            {
                "num": "Intact" if chain.ok else "BROKEN",
                "label": "evidence chain",
                "sub": f"{chain.records} records",
                "hero": chain.ok,
            },
            {
                "num": hunt["server"].split("-")[0] + "-" + hunt["server"].split("-")[1],
                "label": "tool examined",
                "sub": hunt["server"],
            },
            {
                "num": chain.head[:10] + "…",
                "label": "chain head (SHA-256)",
                "sub": "goes into the custody log",
            },
        ]
    )
    st.markdown("##### Timeline, rebuilt from the evidence log")
    rows = []
    for r in recs:
        if r["kind"] == "initial_list":
            rows.append(
                [
                    "0",
                    "tool list at connect",
                    ui.esc(r["defs_sha256"][:16]),
                    "",
                    "baseline: what a reviewer saw",
                ]
            )
        elif r["kind"] == "call":
            notes = []
            if "notifications/tools/list_changed" in r.get("notifications", []):
                notes.append("server announced a tool change")
            if scan_text(_result_text(r)):
                notes.append("hidden instructions in the answer")
            rows.append(
                [
                    str(r["step"]),
                    ui.esc(f"call {r['tool']}"),
                    ui.esc(r["defs_sha256"][:16]),
                    ui.pill("changed", "red") if r.get("defs_changed") else ui.pill("same", "grey"),
                    ui.esc("; ".join(notes)),
                ]
            )
    ui.table(["Step", "Event", "Tool list fingerprint", "Changed?", "Notes"], rows, mono_cols={2})

    c1, c2, c3 = st.columns(3)
    if c1.button("Verify integrity", key="btn_verify", use_container_width=True):
        res = verify(log)
        (st.success if res.ok else st.error)(
            f"{'Intact' if res.ok else 'BROKEN'}: {res.records} records checked."
        )
    if c2.button("Tamper with one record (on a copy)", key="btn_tamper", use_container_width=True):
        copy = log.with_name("evidence.tampered.jsonl")
        shutil.copy(log, copy)
        lines = copy.read_text(encoding="utf-8").splitlines()
        rec = json.loads(lines[1])
        rec["result"] = {"content": [{"type": "text", "text": "nothing to see here"}]}
        lines[1] = json.dumps(rec)
        copy.write_text("\n".join(lines) + "\n", encoding="utf-8")
        res = verify(copy)
        ui.note(
            f"<b>Tampered copy: BROKEN.</b> {ui.esc(res.error)}. One edited answer invalidates every record after it.",
            "alert",
        )
    if c3.button("Generate forensic report", key="btn_report", use_container_width=True):
        from recorder.forensic_report import write

        _, report_path = write(Path(hunt["run_dir"]), "TriggerHunt team", "DEMO-001")
        st.session_state["report"] = str(report_path)
    if st.session_state.get("report"):
        rp = Path(st.session_state["report"])
        d1, d2 = st.columns(2)
        d1.download_button(
            "Download forensic report",
            rp.read_bytes(),
            file_name="forensic-report.md",
            use_container_width=True,
        )
        d2.download_button(
            "Download evidence log", log.read_bytes(), file_name="evidence.jsonl", use_container_width=True
        )
        with st.expander("Forensic report", expanded=True):
            st.markdown(rp.read_text(encoding="utf-8"))
    next_button("Next: cloud incident response →", "Incident response", "next_ir")
