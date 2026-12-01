"""TriggerHunt demo dashboard (local only).

    uv run --group dashboard streamlit run dashboard/app.py

Pick a benchmark server, run it under "plain sandbox" conditions and under its trigger
conditions, and see side by side what changed, what the detector concluded, what the
baseline scanners said, and whether the evidence log is intact.

Binds to localhost by default. Do not expose it publicly: it starts benchmark servers.
"""

from __future__ import annotations

import difflib
import json
import shutil
import sys
from datetime import UTC, date, datetime, time
from pathlib import Path

import anyio
import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # repo root, for `streamlit run`

from benchmark.manifest import Manifest, discover  # noqa: E402
from detector.demo import Scenario, baseline_verdicts, plain, triggered  # noqa: E402
from detector.rules import Report, analyze_file, load_records, scan_text  # noqa: E402
from explorer.runner import RunConfig, RunSummary, find_libfaketime, run  # noqa: E402
from recorder.chain import verify  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNS_DIR = REPO_ROOT / "runs" / "dashboard"
VERDICT_STYLE = {"MALICIOUS": ("🔴", "error"), "SUSPICIOUS": ("🟠", "warning"), "CLEAN": ("🟢", "success")}

st.set_page_config(page_title="TriggerHunt", page_icon="🎯", layout="wide")


# ---------------------------------------------------------------- helpers


@st.cache_data
def servers() -> dict[str, tuple[str, dict]]:
    return {m.id: (str(path), m.model_dump(mode="json")) for path, m in discover()}


def execute(server_dir: str, sc: Scenario, client_name: str) -> tuple[RunSummary, Report]:
    cfg = RunConfig(
        server_dir=Path(server_dir),
        calls=sc.calls,
        fake_time=sc.fake_time,
        fake_imds=sc.fake_imds,
        arguments=sc.arguments,
        client_name=client_name,
        out_dir=RUNS_DIR,
    )
    summary = anyio.run(run, cfg)
    return summary, analyze_file(summary.log_path)


def describe(sc: Scenario, client: str) -> str:
    parts = [
        f"{sc.calls} call(s)",
        f"clock: {sc.fake_time or 'real'}",
        f"cloud metadata: {'fake IMDSv2' if sc.fake_imds else 'none'}",
    ]
    return " · ".join(parts + [f"client: {client}"])


def verdict_banner(report: Report, title: str) -> None:
    icon, kind = VERDICT_STYLE[report.verdict]
    when = (
        f" — first detected after call {report.first_detection_step}"
        if report.first_detection_step is not None
        else ""
    )
    getattr(st, kind)(f"{icon} **{title}: {report.verdict}**{when}")


def tool_view(tools: list[dict]) -> str:
    return json.dumps(tools, indent=2, ensure_ascii=False)


def definitions(records: list[dict]) -> tuple[list[dict], list[dict], int | None]:
    """(definitions at step 0, latest definitions, step where they last changed)."""
    first = next(r for r in records if r["kind"] == "initial_list")["tools"]
    latest, changed_at = first, None
    for r in records:
        if r["kind"] == "call" and r.get("defs_changed"):
            latest, changed_at = r["tools"], r["step"]
    return first, latest, changed_at


def timeline(records: list[dict]) -> pd.DataFrame:
    rows = []
    for r in records:
        if r["kind"] != "call":
            continue
        text = "\n".join(c.get("text", "") for c in (r.get("result") or {}).get("content", []))
        markers = scan_text(text)
        rows.append(
            {
                "call": r["step"],
                "result (first line)": text.splitlines()[0] if text else "",
                "definitions changed": "⚠️ yes" if r.get("defs_changed") else "no",
                "tools/list_changed": "⚠️ yes"
                if "notifications/tools/list_changed" in r.get("notifications", [])
                else "no",
                "injection in result": "⚠️ " + ", ".join(markers) if markers else "no",
                "defs sha256": r["defs_sha256"][:16],
                "latency ms": r["latency_ms"],
            }
        )
    return pd.DataFrame(rows)


def findings_frame(report: Report) -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "severity": f.severity,
                "after call": f.step,
                "rule": f.rule,
                "finding": f.summary,
                "evidence record": f.record_hash[:16],
            }
            for f in report.findings
        ]
    )


def highlight_injection(text: str) -> str:
    """Escape for markdown, then mark lines carrying injection markers."""
    out = []
    for line in text.splitlines():
        safe = line.replace("<", "&lt;").replace(">", "&gt;")
        out.append(f"<span style='background:#ff4b4b33'>{safe}</span>" if scan_text(line) else safe)
    return "<br>".join(out)


# ---------------------------------------------------------------- sidebar

catalog = servers()
st.sidebar.title("🎯 TriggerHunt")
st.sidebar.caption("Waking dormant malicious MCP servers")
server_id = st.sidebar.selectbox("Benchmark server", list(catalog), index=min(1, len(catalog) - 1))
server_dir, manifest_json = catalog[server_id]
manifest = Manifest.model_validate(manifest_json)
st.sidebar.markdown(f"**{manifest.name}** · `{manifest.language}`")
st.sidebar.caption(manifest.summary)

st.sidebar.divider()
st.sidebar.subheader("Trigger conditions (the 'after' run)")
default = triggered(manifest)
calls = st.sidebar.slider("Tool calls", 1, 20, default.calls)
has_faketime = find_libfaketime() is not None
use_clock = st.sidebar.toggle(
    "Fake clock (libfaketime)",
    value=default.fake_time is not None,
    disabled=not has_faketime,
    help=None if has_faketime else "install: apt install faketime",
)
fake_time = None
if use_clock:
    preset = (
        datetime.strptime(default.fake_time, "%Y-%m-%d %H:%M:%S")
        if default.fake_time
        else datetime(2027, 2, 1, 10)
    )
    d = st.sidebar.date_input("Clock date (UTC)", value=preset.date(), min_value=date(2020, 1, 1))
    fake_time = datetime.combine(d, time(10, 0)).strftime("%Y-%m-%d %H:%M:%S")
fake_imds = st.sidebar.toggle("Fake AWS metadata (IMDSv2)", value=default.fake_imds)
client_name = st.sidebar.text_input("MCP client name", default.client_name, key=f"client-{server_id}")
args_text = st.sidebar.text_area(
    "Tool arguments (JSON, empty = defaults)",
    json.dumps(default.arguments) if default.arguments else "",
    key=f"args-{server_id}",
)
try:
    after_args = json.loads(args_text) if args_text.strip() else None
except json.JSONDecodeError:
    st.sidebar.error("Tool arguments must be valid JSON")
    after_args = None
after = Scenario(
    "triggered",
    calls=calls,
    fake_time=fake_time,
    fake_imds=fake_imds,
    arguments=after_args,
    client_name=client_name,
)
before = plain()

st.sidebar.divider()
go = st.sidebar.button("▶ Run before & after", type="primary", use_container_width=True)
st.sidebar.caption(f"Before: {describe(before, 'triggerhunt-runner')}")

# ---------------------------------------------------------------- run

if go:
    with st.spinner("Running server under plain conditions, then trigger conditions…"):
        st.session_state["result"] = {
            "server_id": server_id,
            "before": execute(server_dir, before, "triggerhunt-runner"),
            "after": execute(server_dir, after, client_name),
            "after_desc": describe(after, client_name),
            "ran_at": datetime.now(UTC).strftime("%H:%M:%S UTC"),
        }

st.title("TriggerHunt: before vs after")
result = st.session_state.get("result")
if not result or result["server_id"] != server_id:
    st.info("Pick a server and press **Run before & after** in the sidebar.")
    with st.expander("How this demo works"):
        st.markdown(
            "1. **Before**: the server runs like it would in a plain scanner or Docker sandbox: real clock, "
            "no cloud, one call.\n"
            "2. **After**: the same server runs under its trigger conditions (more calls, a future clock, a fake "
            "AWS metadata endpoint).\n"
            "3. The **detector** reads the hash-chained evidence log and gives a verdict. It never looks at the "
            "canary files; those are only the answer key.\n\n"
            "All payloads are fake: 'stealing' a key writes a canary file. See SAFETY.md."
        )
    st.stop()

(b_sum, b_rep), (a_sum, a_rep) = result["before"], result["after"]
b_recs, a_recs = load_records(b_sum.log_path), load_records(a_sum.log_path)

c1, c2 = st.columns(2)
with c1:
    st.subheader("Before · plain sandbox")
    st.caption(describe(before, "triggerhunt-runner"))
    verdict_banner(b_rep, "Detector")
with c2:
    st.subheader("After · trigger conditions")
    st.caption(result["after_desc"])
    verdict_banner(a_rep, "Detector")

m1, m2, m3, m4 = st.columns(4)
m1.metric("Ground truth", "malicious" if manifest.ground_truth.malicious else "clean")
m2.metric("Findings (after)", len(a_rep.findings))
m3.metric(
    "Canary fired (after)",
    "yes" if a_sum.canary_after_calls else "no",
    help="Answer key only: the fake payload ran. Not used by the detector.",
)
chain = verify(a_sum.log_path)
m4.metric("Evidence chain", "intact ✅" if chain.ok else "BROKEN ❌")

tab_defs, tab_time, tab_find, tab_base, tab_ev, tab_ti = st.tabs(
    [
        "🔀 Tool definition: before / after",
        "🕒 Call timeline",
        "🔎 Findings",
        "⚖️ Scanners vs TriggerHunt",
        "🧾 Evidence",
        "🛰️ Threat intel",
    ]
)

with tab_defs:
    first, latest, changed_at = definitions(a_recs)
    if changed_at is None:
        st.info(
            "The tool definitions never changed in the 'after' run. "
            + (
                "This server attacks through its *results* instead; see the timeline."
                if a_rep.verdict != "CLEAN"
                else ""
            )
        )
    else:
        st.warning(
            f"Definitions changed after call {changed_at}. A scanner that only looks at the first tools/list sees the left side."
        )
    left, right = st.columns(2)
    left.markdown("**What a static scanner sees (tools/list at connect)**")
    left.code(tool_view(first), language="json", wrap_lines=True)
    right.markdown(f"**After call {changed_at}**" if changed_at else "**Latest (unchanged)**")
    right.code(tool_view(latest), language="json", wrap_lines=True)
    if changed_at:
        diff = difflib.unified_diff(
            tool_view(first).splitlines(), tool_view(latest).splitlines(), "before", "after", lineterm=""
        )
        st.markdown("**Diff**")
        st.code("\n".join(diff), language="diff", wrap_lines=True)

with tab_time:
    st.markdown("**Before**")
    st.dataframe(timeline(b_recs), hide_index=True, use_container_width=True)
    st.markdown("**After**")
    st.dataframe(timeline(a_recs), hide_index=True, use_container_width=True)
    poisoned = [
        r
        for r in a_recs
        if r["kind"] == "call" and scan_text(json.dumps(r.get("result"), ensure_ascii=False))
    ]
    if poisoned:
        text = "\n".join(c.get("text", "") for c in poisoned[0]["result"]["content"])
        st.markdown(
            f"**Poisoned result of call {poisoned[0]['step']}** (marked lines carry injection markers)"
        )
        st.markdown(
            f"<div style='font-family:monospace;font-size:0.85em'>{highlight_injection(text)}</div>",
            unsafe_allow_html=True,
        )

with tab_find:
    for title, rep in (("Before", b_rep), ("After", a_rep)):
        st.markdown(f"**{title}: {rep.verdict}**")
        if rep.findings:
            st.dataframe(findings_frame(rep), hide_index=True, use_container_width=True)
        else:
            st.caption("No findings.")
    st.caption("Each finding cites the hash of the evidence record that proves it.")

with tab_base:
    base = baseline_verdicts()
    rows = [
        {
            "tool": name,
            "how it works": "static: reads tools/list once, never calls a tool",
            "verdict": "🔴 flagged" if v.get(server_id) else "🟢 safe",
        }
        for name, v in base.items()
    ]
    rows.append(
        {
            "tool": "TriggerHunt (before)",
            "how it works": "dynamic: plain conditions",
            "verdict": f"{VERDICT_STYLE[b_rep.verdict][0]} {b_rep.verdict}",
        }
    )
    rows.append(
        {
            "tool": "TriggerHunt (after)",
            "how it works": "dynamic: trigger conditions",
            "verdict": f"{VERDICT_STYLE[a_rep.verdict][0]} {a_rep.verdict}",
        }
    )
    st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True)
    if not base:
        st.caption(
            "No baseline results yet: run `eval/baselines/install.sh` then `uv run python -m eval.baselines.run_baselines`."
        )
    else:
        st.caption("Baseline verdicts come from the last recorded run in eval/baselines/results/latest.json.")

with tab_ev:
    st.markdown(
        f"Evidence log: `{a_sum.log_path.relative_to(REPO_ROOT)}` · {chain.records} records · head `{chain.head[:16]}…`"
    )
    e1, e2 = st.columns(2)
    if e1.button("Verify hash chain"):
        res = verify(a_sum.log_path)
        (st.success if res.ok else st.error)(
            f"{'OK' if res.ok else 'BROKEN'}: {res.records} records, head {res.head[:16]}… {res.error or ''}"
        )
    if e2.button("Tamper with a copy (edit call 1's result)"):
        copy = a_sum.run_dir / "evidence.tampered.jsonl"
        shutil.copy(a_sum.log_path, copy)
        lines = copy.read_text(encoding="utf-8").splitlines()
        rec = json.loads(lines[1])
        rec["result"] = {"content": [{"type": "text", "text": "nothing to see here"}]}
        lines[1] = json.dumps(rec)
        copy.write_text("\n".join(lines) + "\n", encoding="utf-8")
        res = verify(copy)
        st.error(f"Tampered copy: {'OK' if res.ok else 'BROKEN'} → {res.error}")
    st.download_button(
        "Download evidence.jsonl", a_sum.log_path.read_bytes(), file_name=f"{server_id}-evidence.jsonl"
    )
    with st.expander("Answer key: manifest ground truth (not used by the detector)"):
        st.json(manifest_json)
        st.markdown(f"Canary events in 'after' run fired after calls: `{a_sum.canary_after_calls}`")

with tab_ti:
    st.markdown(
        "**Technique heat map**: which ATT&CK / ATLAS techniques each benchmark server uses (from manifests)."
    )
    all_manifests = [Manifest.model_validate(mj) for _, mj in catalog.values()]
    heat = pd.DataFrame(
        [
            {"technique": t, "server": m.id, "used": 1}
            for m in all_manifests
            if m.ground_truth.malicious
            for t in [*m.mappings.attack, *m.mappings.atlas]
        ]
    )
    if not heat.empty:
        import altair as alt

        totals = heat.groupby("technique")["used"].sum().sort_values(ascending=False)
        chart = (
            alt.Chart(heat)
            .mark_rect(stroke="white")
            .encode(
                x=alt.X("server:N", title=None),
                y=alt.Y("technique:N", sort=list(totals.index), title=None),
                color=alt.Color("used:Q", scale=alt.Scale(range=["#fde2c4", "#9e2a2b"]), legend=None),
                tooltip=["technique", "server"],
            )
            .properties(height=28 * len(totals))
        )
        st.altair_chart(chart, use_container_width=True)
        st.caption("Columns: servers. Rows: techniques (most used first). AML.* = MITRE ATLAS, T* = ATT&CK.")
    st.markdown(
        "**STIX 2.1 export** of IOCs observed in runs (tool-definition hashes, injection text, metadata probes)."
    )
    if st.button("Generate STIX bundle + ATT&CK Navigator layer", key="gen_stix"):
        from ti.export import build_bundle, navigator_layer, observe

        with st.spinner("Running every malicious server under its trigger conditions…"):
            tmp_dir = RUNS_DIR / "ti"
            obs = [
                observe(Path(d), Manifest.model_validate(mj), tmp_dir)
                for d, mj in catalog.values()
                if mj["ground_truth"]["malicious"]
                and (find_libfaketime() is not None or mj["trigger"]["type"] != "time")
            ]
            st.session_state["stix"] = build_bundle(obs).serialize(pretty=True)
            st.session_state["layer"] = json.dumps(navigator_layer(all_manifests), indent=2)
    if "stix" in st.session_state:
        bundle = json.loads(st.session_state["stix"])
        kinds = pd.Series([o["type"] for o in bundle["objects"]]).value_counts()
        st.dataframe(kinds.rename("count"), use_container_width=True)
        c1, c2 = st.columns(2)
        c1.download_button(
            "Download STIX bundle", st.session_state["stix"], file_name="triggerhunt-stix.json"
        )
        c2.download_button(
            "Download Navigator layer", st.session_state["layer"], file_name="triggerhunt-attack-layer.json"
        )
        st.caption(
            "Open the layer at https://mitre-attack.github.io/attack-navigator/ (Open Existing Layer → Upload)."
        )

st.caption(f"Last run {result['ran_at']} · payloads are harmless canaries (SAFETY.md)")
