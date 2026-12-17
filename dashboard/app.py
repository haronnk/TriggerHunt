"""TriggerHunt: the Cloud Security (CY372IA) lab Part B front end (local only).

    uv run --group dashboard streamlit run dashboard/app.py

Eleven pages in a top navigation bar, framed for the Cloud Security subject: Overview (Part B
checklist + scanner scoreboard) · How it works · Live hunt · Evidence · Architecture · Controls ·
Incident response · Recovery · Threat model · Compliance · Threat intel. Live hunt and Evidence run
the real explorer, detector and hash chain (live.py); the cloud pages read their content from docs/
and infra/ (cloud.py), so the screen and the documents agree. Binds to localhost only (.streamlit/config.toml).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # repo root, for `streamlit run`
sys.path.insert(0, str(Path(__file__).resolve().parent))  # dashboard/, for ui.py, cloud.py, live.py

import cloud  # noqa: E402
import explain  # noqa: E402
import live  # noqa: E402
import ui  # noqa: E402

from benchmark.manifest import Manifest, discover  # noqa: E402
from explorer.runner import find_libfaketime  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNS_DIR = REPO_ROOT / "runs" / "dashboard"
RESULTS = REPO_ROOT / "eval"

PAGES = [
    "Overview",
    "How it works",
    "Live hunt",
    "Evidence",
    "Architecture",
    "Controls",
    "Incident response",
    "Recovery",
    "Threat model",
    "Compliance",
    "Threat intel",
]
NAV_LABELS = {
    "Incident response": "Response",
    "Architecture": "Design",
    "Threat model": "STRIDE",
    "How it works": "How it works",
}
M = cloud.MEASURED

st.set_page_config(page_title="TriggerHunt", page_icon="☁️", layout="wide", initial_sidebar_state="collapsed")
ui.apply()


def _go(page: str) -> None:
    st.session_state["nav"] = page


def next_button(label: str, page: str, key: str) -> None:
    st.button(label, key=key, on_click=_go, args=(page,), type="primary")


@st.cache_data
def servers() -> dict[str, tuple[str, dict]]:
    """Benchmark servers for the Live hunt page: id -> (directory, manifest as JSON)."""
    return {m.id: (str(path), m.model_dump(mode="json")) for path, m in discover()}


def render_overview() -> None:
    ui.header(
        "Cloud Security · CY372IA lab Part B · RVCE CSE-CY",
        "A small production system, secured in layers",
        "We built a website, a database and backups on <b>AWS</b>, all from "
        "Terraform, and extended it to <b>GCP</b> as a bonus second cloud. Every layer is locked down: identity, network, encryption, monitoring. A <b>canary key</b> "
        "with zero permissions is planted on the server; when an attacker uses it, the cloud <b>detects and "
        "contains</b> the incident on its own. All numbers below were measured on our real AWS account.",
    )
    ui.kpis(
        [
            {
                "num": M["eb_alert"],
                "label": "Attack to alert",
                "sub": "canary key used → EventBridge → Lambda",
            },
            {
                "num": M["eb_contain"],
                "label": "Attack to contained",
                "sub": "key off, host quarantined",
                "hero": True,
            },
            {"num": M["rto"], "label": "Database recovery (RTO)", "sub": "point-in-time restore drill"},
            {"num": M["rpo"], "label": "Data at risk (RPO)", "sub": "target: 24 h"},
        ]
    )
    st.markdown("### Lab Part B, line by line")
    ui.table(
        ["Requirement", "What we built", "Show it in", "Status"],
        [
            [f"<b>{ui.esc(req)}</b>", ui.esc(built), ui.esc(where), ui.pill(status, kind)]
            for req, built, where, status, kind in cloud.CHECKLIST
        ],
    )
    ui.note(
        "<b>Shared responsibility.</b> AWS (and Google, for the GCP bonus) secure the hardware and the managed services. Everything on "
        "these pages (IAM, network rules, encryption settings, logging, response, backups) is our side of it."
    )
    st.markdown("### Where the attack starts: tools that turn malicious later")
    st.markdown(
        "AI agents on cloud servers load third-party tools (MCP servers). A <b>rug-pull</b> tool looks harmless "
        "when reviewed, then turns malicious after a trigger (the 3rd call, a future date, a real cloud machine) "
        "and reaches for cloud credentials. TriggerHunt wakes it before it reaches production:",
        unsafe_allow_html=True,
    )
    render_scoreboard(servers())


def render_scoreboard(catalog: dict) -> None:
    """TriggerHunt against two real MCP scanners on our 16 benchmark servers (eval/ results)."""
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


def render_threat_intel(catalog: dict) -> None:
    ui.header(
        "Cloud Security · threat intelligence",
        "Techniques, indicators and a shareable STIX feed",
        "What the malicious tools do, mapped to MITRE ATT&amp;CK and ATLAS, and the indicators we observed, "
        "exported as STIX 2.1 so a cloud SOC can load them.",
    )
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
        from ti.export import build_bundle, navigator_layer, observe, triggered

        with st.spinner("Running every malicious server under its trigger conditions…"):
            tmp_dir = RUNS_DIR / "ti"
            have_clock = find_libfaketime() is not None
            mal = [
                (d, Manifest.model_validate(mj))
                for d, mj in catalog.values()
                if mj["ground_truth"]["malicious"]
            ]
            skipped = [m.id for _, m in mal if triggered(m).fake_time and not have_clock]
            obs = [observe(Path(d), m, tmp_dir) for d, m in mal if m.id not in skipped]
            st.session_state["stix_skipped"] = skipped
            st.session_state["stix"] = build_bundle(obs).serialize(pretty=True)
            st.session_state["layer"] = json.dumps(navigator_layer(all_manifests), indent=2)
    if "stix" in st.session_state:
        if st.session_state.get("stix_skipped"):
            ui.note(
                "Skipped (need libfaketime for the fake clock, installed by scripts/setup.sh): "
                + ui.esc(", ".join(st.session_state["stix_skipped"]))
            )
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


def render_architecture() -> None:
    ui.header(
        "Architecture",
        "One AWS system from attack to evidence, plus a GCP bonus",
        "Traffic enters through WAF and the load balancer and can only move one tier inward. The canary key "
        "lives on the app server; its use is seen by CloudTrail on two independent paths, and the containment "
        "Lambda locks the server down and stores the incident where nobody can edit it.",
    )
    st.graphviz_chart(cloud.DIAGRAM, width="stretch")
    st.markdown("### Defence in depth")
    cols, rows = cloud.md_table((cloud.DOCS / "architecture.md").read_text(encoding="utf-8"), "Layer")
    ui.table(cols, [[cloud.md_inline(c) for c in r] for r in rows])
    st.markdown("### Trust boundaries")
    ui.table(
        ["Boundary", "Rule"],
        [
            ["Internet → VPC", ui.esc("Only the ALB is public, behind WAF, restricted to the admin IP")],
            [
                "App server → cloud control plane",
                ui.esc("Its credentials are canaries; its role reads one SSM parameter"),
            ],
            [
                "Evidence store → everyone",
                ui.esc("Write-once: even the containment Lambda can only add incidents"),
            ],
            ["CI → cloud", ui.esc("Short-lived OIDC credentials, read-only, main branch only")],
            ["Laptop → cloud", ui.esc("Terraform with the team's MFA login; state never enters git")],
        ],
    )


def render_controls() -> None:
    ui.header(
        "Security controls",
        "Identity, network, encryption, monitoring",
        "Each control below is a Terraform resource in <span class='mono'>infra/aws/</span>, reviewed by "
        "Checkov in CI before it can reach <span class='mono'>main</span>.",
    )
    aws, gcp = cloud.terraform_counts("aws"), cloud.terraform_counts("gcp")
    n_controls = sum(len(rows) for _, rows in cloud.CONTROLS)
    ui.kpis(
        [
            {
                "num": M["aws_resources"],
                "label": "AWS resources deployed",
                "sub": "all from Terraform, none by hand",
            },
            {
                "num": str(sum(aws.values())),
                "label": "AWS resource blocks",
                "sub": f"in {len(aws)} Terraform files",
            },
            {
                "num": str(n_controls),
                "label": "Controls on this page",
                "sub": "each one cites its Terraform file",
            },
            {
                "num": str(sum(gcp.values())),
                "label": "GCP resource blocks (bonus)",
                "sub": f"in {len(gcp)} Terraform files, partly applied",
            },
        ]
    )
    for area, rows in cloud.CONTROLS:
        st.markdown(f"### {area}")
        ui.table(
            ["Control", "How", "Terraform"],
            [[f"<b>{ui.esc(c)}</b>", ui.esc(h), ui.esc(f)] for c, h, f in rows],
            mono_cols={2},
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
        "Incident detection and response",
        "A stolen key is used. The cloud locks itself down.",
        "On the app server we plant a <b>canary key</b>: a real-looking AWS credential with <b>zero "
        "permissions</b>. No legitimate user ever touches it, so any use is an attack. We fired it on the real "
        "account; the button below replays it with our <b>real containment code</b> against a simulated AWS "
        "account, safe to run anywhere.",
    )
    flow = [
        ("Attacker reads the canary key", "bad"),
        ("Calls AWS with it", "bad"),
        ("CloudTrail logs it", ""),
        ("EventBridge + CloudWatch Logs match it", ""),
        ("Containment Lambda", "act"),
    ]
    st.markdown(
        '<div class="flow">'
        + '<span class="arrow">→</span>'.join(f'<span class="box {k}">{ui.esc(t)}</span>' for t, k in flow)
        + "</div>",
        unsafe_allow_html=True,
    )
    st.markdown("### Measured on the real AWS account (2026-12-16)")
    ui.table(
        ["Detection path", "Time to alert", "Time to contain"],
        [
            ["EventBridge (run 1)", f"<b>{M['eb_alert']}</b>", f"<b>{M['eb_contain']}</b>"],
            ["CloudWatch Logs subscription (run 2)", ui.esc(M["logs_alert"]), ui.esc(M["logs_contain"])],
        ],
    )
    ui.note("Two independent paths on purpose: if EventBridge fails, the log subscription still fires.")
    st.markdown("### Replay it here")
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
                "label": "Simulated attack to contained",
                "sub": f"no CloudTrail delay here; real AWS measured {M['eb_contain']}",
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


def render_recovery() -> None:
    ui.header(
        "Backup and recovery",
        "Backups are only real once you restore one",
        "Daily AWS Backup into a KMS-encrypted vault, plus a recovery drill: we restored the live database into "
        "a new private, encrypted instance and timed it.",
    )
    ui.kpis(
        [
            {"num": M["rto"], "label": "RTO: request to available", "sub": "target ≤ 30 min", "hero": True},
            {"num": M["rpo"], "label": "RPO: data at risk", "sub": "target ≤ 24 h"},
            {"num": "7 days", "label": "Backup retention", "sub": "daily, encrypted vault"},
        ]
    )
    drill = (cloud.DOCS / "runbooks" / "restore-drill.md").read_text(encoding="utf-8")
    for title, starts in [
        ("What is backed up", "Resource"),
        ("Drill 1 timeline (source: CloudTrail + RDS events)", "Time (UTC)"),
    ]:
        st.markdown(f"### {title}")
        cols, rows = cloud.md_table(drill, starts)
        ui.table(cols, [[cloud.md_inline(c) for c in r] for r in rows])
    ui.note(
        "<b>Checked after the restore:</b> status available, storage encrypted, not publicly accessible. "
        "<b>Not done yet:</b> marker rows, re-pointing the app, the EC2 volume restore, and the AWS Backup "
        "(not point-in-time) path. Full procedure: <span class='mono'>docs/runbooks/restore-drill.md</span>."
    )


def render_threat_model() -> None:
    ui.header(
        "Threat model (STRIDE)",
        "Every cloud element, every threat, and what stops it",
        "Spoofing · Tampering · Repudiation · Information disclosure · Denial of service · Elevation of privilege. "
        "<b>done</b> = in code and tested; <b>partial</b> = part built; <b>accepted</b> = known risk, chosen on "
        "purpose for a student lab.",
    )
    cols, rows = cloud.stride_rows()
    kinds = {"done": "green", "partial": "amber", "planned": "grey", "accepted": "blue"}

    def status(cell: str) -> str:
        word = cell.split()[0].strip("*").lower() if cell else ""
        return ui.pill(cell, kinds.get(word, "grey"))

    ui.table(
        cols,
        [[f"<b>{ui.esc(r[0])}</b>", *[cloud.md_inline(c) for c in r[1:-1]], status(r[-1])] for r in rows],
    )
    ui.note(
        "<b>Top residual risks.</b> GOVERNANCE-mode Object Lock can be bypassed by an admin (so the lab can be torn "
        "down); CloudTrail delivery delay bounds detection time; single-AZ database, no NAT and HTTP without a "
        "certificate are cost trade-offs, each documented in the Terraform."
    )


def render_compliance() -> None:
    ui.header(
        "Compliance and tools",
        "Mapped to the standards, checked on every change",
        "A mapping for discussion, not a certification claim. Source: <span class='mono'>docs/compliance.md</span>.",
    )
    st.markdown("### Security tools")
    ui.table(
        ["Tool", "Used for"],
        [
            ["Terraform", ui.esc("All infrastructure (AWS, GCP bonus), reviewed as code")],
            ["Checkov", ui.esc("IaC security scan in CI; every skip has a written reason")],
            ["gitleaks + GitGuardian", ui.esc("Block keys and secrets in commits and pull requests")],
            ["GitHub Actions", ui.esc("Required checks on main: tests, secrets, Terraform AWS + GCP")],
            ["CloudTrail, GuardDuty, WAF", ui.esc("Audit, threat detection, web filtering")],
            ["KMS / Cloud KMS", ui.esc("Customer-managed encryption keys with rotation")],
            ["AWS Backup", ui.esc("Daily backups, restore drill")],
        ],
    )
    for head, body in cloud.compliance_sections():
        st.markdown(f"### {head}")
        st.markdown(body)


RENDER = {
    "Overview": render_overview,
    "How it works": explain.render_how_it_works,
    "Live hunt": lambda: live.render_live_hunt(servers()),
    "Evidence": live.render_evidence,
    "Architecture": render_architecture,
    "Controls": render_controls,
    "Incident response": render_incident_response,
    "Recovery": render_recovery,
    "Threat model": render_threat_model,
    "Compliance": render_compliance,
    "Threat intel": lambda: render_threat_intel(servers()),
}

# ---------------------------------------------------------------- navigation

st.session_state.setdefault("nav", PAGES[0])
st.markdown('<div class="brand">TriggerHunt</div>', unsafe_allow_html=True)
navcols = st.columns(len(PAGES), gap="small")
for col, name in zip(navcols, PAGES, strict=True):
    col.button(
        NAV_LABELS.get(name, name),
        key=f"nav_{name}",
        on_click=_go,
        args=(name,),
        type="primary" if st.session_state["nav"] == name else "secondary",
        width="stretch",
    )
page = st.session_state["nav"]
st.markdown('<div class="navline"></div>', unsafe_allow_html=True)

RENDER[page]()
i = PAGES.index(page)
if i + 1 < len(PAGES):
    nxt = PAGES[i + 1]
    next_button(f"Next: {nxt.lower()} →", nxt, f"next_{i}")

st.markdown(
    '<div class="foot">TriggerHunt team · RVCE CSE-CY · own AWS and GCP accounts only (SAFETY.md)</div>',
    unsafe_allow_html=True,
)
