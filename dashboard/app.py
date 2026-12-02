"""TriggerHunt dashboard: the presentation front end (local only).

    uv run --group dashboard streamlit run dashboard/app.py

Five pages in a top navigation bar, all driven by on-screen buttons:
Overview · Live hunt · Evidence · Incident response · Threat intel.
Binds to localhost by default. Do not expose it publicly: it starts benchmark servers.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # repo root, for `streamlit run`
sys.path.insert(0, str(Path(__file__).resolve().parent))  # dashboard/, for ui.py and live.py

import explain  # noqa: E402
import live  # noqa: E402
import ui  # noqa: E402

from benchmark.manifest import Manifest, discover  # noqa: E402
from explorer.runner import find_libfaketime  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNS_DIR = REPO_ROOT / "runs" / "dashboard"
RESULTS = REPO_ROOT / "eval"
PAGES = ["Overview", "How it works", "Live hunt", "Evidence", "Incident response", "Threat intel"]
NAV_LABELS = {"Incident response": "Response"}  # short labels for the top bar

st.set_page_config(page_title="TriggerHunt", page_icon="🎯", layout="wide", initial_sidebar_state="collapsed")
ui.apply()


@st.cache_data
def servers() -> dict[str, tuple[str, dict]]:
    return {m.id: (str(path), m.model_dump(mode="json")) for path, m in discover()}


def render_threat_intel(catalog: dict) -> None:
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
            .mark_rect(stroke="#0B0E1C", strokeWidth=2, cornerRadius=4)
            .encode(
                x=alt.X("server:N", title=None),
                y=alt.Y("technique:N", sort=list(totals.index), title=None),
                color=alt.Color("used:Q", scale=alt.Scale(range=["#8B6CFF", "#22D3EE"]), legend=None),
                tooltip=["technique", "server"],
            )
            .properties(height=28 * len(totals))
        )
        st.altair_chart(chart, width="stretch")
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
        st.dataframe(kinds.rename("count"), width="stretch")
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


def render_overview(catalog: dict) -> None:
    ui.header(
        "Threat intelligence · RVCE CSE-CY",
        "AI-agent tools that turn malicious later",
        "AI agents load third-party tools (<b>MCP servers</b>). A <b>rug-pull</b> server looks harmless when it is "
        "reviewed, then turns malicious after a <b>trigger</b>: the 3rd call, a future date, a real cloud machine, "
        "a real agent's name. Existing scanners look once and report “safe”. TriggerHunt recreates the trigger "
        "conditions, watches what the tool does, and raises the alarm.",
    )
    base = json.loads((RESULTS / "baselines" / "results" / "latest.json").read_text(encoding="utf-8"))
    sweep = json.loads((RESULTS / "results" / "sweep.json").read_text(encoding="utf-8"))
    sc, ss = base["scores"], sweep["scores"]
    n = ss["malicious_total"]
    ui.kpis(
        [
            {
                "num": f"{sc['cisco-yara']['detected']}/{n}",
                "label": "Cisco mcp-scanner",
                "sub": "static scan, reads tool text once",
                "frac": sc["cisco-yara"]["detected"] / n,
            },
            {
                "num": f"{sc['mcp-shield']['detected']}/{n}",
                "label": "MCP Shield",
                "sub": "static scan, reads tool text once",
                "frac": sc["mcp-shield"]["detected"] / n,
            },
            {
                "num": f"{sc['mcp-shield-as-claude-code']['detected']}/{n}",
                "label": "MCP Shield, posing as Claude Code",
                "sub": "catches the identity trick only",
                "frac": sc["mcp-shield-as-claude-code"]["detected"] / n,
            },
            {
                "num": f"{ss['detected']}/{n}",
                "label": "TriggerHunt",
                "sub": f"{ss['false_positives']} false alarms on {ss['clean_total']} clean servers",
                "frac": ss["detected"] / n,
                "hero": True,
            },
        ]
    )
    st.markdown("### Every server, every system")
    rows_b = {r["server"]: r for r in base["rows"]}
    sweep_by = {r["server_id"]: r for r in sweep["results"]}
    suspicious = set(ss.get("missed_malicious_rated_suspicious", []))
    rows, classes = [], []
    for sid, (_, mj) in catalog.items():
        m = Manifest.model_validate(mj)
        b, sw = rows_b.get(sid, {}), sweep_by.get(sid, {})
        mal = m.ground_truth.malicious

        def scanner(flag, mal=mal) -> str:
            if not mal:
                return ui.pill("no alarm", "green") if flag is False else ui.pill("false alarm", "red")
            return ui.pill("caught", "red") if flag else ui.pill("missed", "grey")

        if not mal:
            th = ui.pill("no alarm", "green") if sw and not sw.get("detected") else ui.pill("—", "grey")
        elif sw.get("detected"):
            th = ui.pill("caught", "red")
        else:
            th = ui.pill("suspicious only", "amber") if sid in suspicious else ui.pill("missed", "grey")
        how = ui.esc(f"{sw['condition']}  ·  {sw['sessions']} sessions") if sw.get("detected") else ""
        rows.append(
            [
                ui.esc(sid),
                ui.pill("malicious", "red") if mal else ui.pill("clean", "green"),
                ui.esc(m.trigger.type.value.replace("_", " ")),
                scanner(b.get("cisco-yara")),
                scanner(b.get("mcp-shield")),
                th,
                how,
            ]
        )
        classes.append("" if mal else "clean")
    ui.table(
        ["Server", "Truth", "Trigger", "Cisco", "MCP Shield", "TriggerHunt", "How TriggerHunt woke it"],
        rows,
        classes,
        mono_cols={0},
    )
    ui.note(
        "<b>Why the scanners miss them.</b> They connect, read the tool list once and check the text. They never "
        "call a tool, so a server that turns malicious later always looks clean to them. "
        "<b>TriggerHunt's one miss</b> is mal-011, which leaks data over the network: we see <i>that</i> it "
        "connected (rated suspicious), not <i>what</i> it sent."
    )


STEP_NAMES = {
    "deactivate_key": "Disable the stolen key",
    "revoke_sessions": "Revoke active sessions",
    "quarantine": "Quarantine the server",
    "snapshot": "Forensic disk copy",
    "record": "Lock the evidence",
    "alert": "Alert the team",
}


def render_incident_response() -> None:
    ui.header(
        "Cloud incident response",
        "A stolen key is used. The cloud locks itself down.",
        "On the decoy production server we plant a <b>canary key</b>: a real-looking AWS credential with "
        "<b>zero permissions</b>. No legitimate user ever touches it, so any use is an attack. Below, our "
        "<b>real containment code</b> (the AWS Lambda) runs against a <b>simulated AWS account</b>; the real "
        "account is waiting on AWS verification.",
    )
    flow = [
        ("Malicious tool reads the decoy key", "bad"),
        ("Calls AWS with it", "bad"),
        ("CloudTrail logs it", ""),
        ("EventBridge matches the canary", ""),
        ("Containment Lambda", "act"),
    ]
    st.markdown(
        '<div class="flow">'
        + '<span class="arrow">→</span>'.join(f'<span class="box {k}">{ui.esc(t)}</span>' for t, k in flow)
        + "</div>",
        unsafe_allow_html=True,
    )
    if st.button("Simulate: attacker uses the canary key", type="primary", key="simulate_ir"):
        from playbooks.simulate_aws import simulate

        with st.spinner("Building a simulated AWS account and replaying the attack…"):
            st.session_state["ir"] = simulate()
    r = st.session_state.get("ir")
    if not r:
        ui.note("Press the button to replay the attack and watch the six response steps.")
        return
    inc, b, a = r["incident"], r["before"], r["after"]
    ev = r["event"]["detail"]
    ui.note(
        f"<b>Attack detected.</b> <span class='mono'>{ui.esc(ev['eventName'])}</span> called with canary key "
        f"<span class='mono'>{ui.esc(b['key'])}</span> from <span class='mono'>{ui.esc(ev['sourceIPAddress'])}</span>.",
        "alert",
    )
    steps = "".join(
        f'<div class="step{"" if s["ok"] else " fail"}"><div class="n">STEP {i}</div>'
        f'<div class="t">{ui.esc(STEP_NAMES.get(s["step"], s["step"]))}</div>'
        f'<div class="ms">{"done" if s["ok"] else "FAILED"} · {s["ms"]:.0f} ms</div></div>'
        for i, s in enumerate(inc["timeline"], 1)
    )
    st.markdown(f'<div class="steps">{steps}</div>', unsafe_allow_html=True)
    ui.kpis(
        [
            {
                "num": f"{inc['time_to_contain_s']} s",
                "label": "Attack to contained",
                "sub": "simulation; real AWS adds CloudTrail's delay of a few minutes",
                "hero": True,
            },
            {"num": a["key_status"], "label": "Canary key", "sub": "was Active"},
            {
                "num": "Refused",
                "label": "Attempt to delete the evidence",
                "sub": "S3 Object Lock, write-once",
            },
        ]
    )
    st.markdown("### Before and after, read back from the simulated account")
    ui.table(
        ["What", "Before", "After"],
        [
            ["Canary key", ui.pill("Active", "red"), ui.pill(a["key_status"], "green")],
            [
                "Server network access",
                ui.esc(f"normal ({b['security_groups'][0]})"),
                ui.pill("quarantined: no traffic in or out", "green"),
            ],
            [
                "Server sessions",
                ui.esc("valid"),
                ui.esc(f"denied if issued before {a['sessions_revoked_before']}"),
            ],
            [
                "Forensic disk copy",
                ui.esc("none"),
                f"<span class='mono'>{ui.esc(', '.join(a['snapshots']))}</span>",
            ],
            [
                "Incident record",
                ui.esc("none"),
                f"<span class='mono'>{ui.esc(a['evidence'])}</span><br>locked until {ui.esc(a['lock_until'][:10])}",
            ],
            ["Delete the evidence", "", ui.pill(a["delete_attempt"].split(":")[0], "green")],
        ],
    )
    with st.expander("Full incident record (JSON)"):
        st.json(inc)


# ---------------------------------------------------------------- navigation

catalog = servers()
st.session_state.setdefault("nav", PAGES[0])
brand, *navcols = st.columns([1.3] + [1] * len(PAGES))
brand.markdown('<div class="brand">TriggerHunt</div>', unsafe_allow_html=True)
for col, name in zip(navcols, PAGES, strict=True):
    col.button(
        NAV_LABELS.get(name, name),
        key=f"nav_{name}",
        on_click=live._go,
        args=(name,),
        type="primary" if st.session_state["nav"] == name else "secondary",
        width="stretch",
    )
page = st.session_state["nav"]
st.markdown('<div class="navline"></div>', unsafe_allow_html=True)

if page == "Overview":
    render_overview(catalog)
    live.next_button("Next: how it works →", "How it works", "next_how")
elif page == "How it works":
    explain.render_how_it_works()
    live.next_button("Start the live hunt →", "Live hunt", "next_hunt")
elif page == "Live hunt":
    live.render_live_hunt(catalog)
elif page == "Evidence":
    live.render_evidence()
elif page == "Incident response":
    render_incident_response()
    live.next_button("Next: threat intelligence →", "Threat intel", "next_ti")
else:
    ui.header("Threat intelligence", "Techniques, indicators and a shareable STIX feed")
    render_threat_intel(catalog)

st.markdown(
    '<div class="foot">TriggerHunt · RVCE CSE-CY · payloads are harmless canaries (SAFETY.md)</div>',
    unsafe_allow_html=True,
)
