"""TriggerHunt: the Cloud Security (CY372IA) lab Part B front end (local only).

    uv run --group dashboard streamlit run dashboard/app.py

Nine pages in a top navigation bar: Overview · Live hunt · Evidence · Architecture · Controls ·
Incident response · Recovery · Threat model · Compliance. Live hunt and Evidence run the real
explorer, detector and hash chain (live.py); the cloud pages read their content from docs/ and infra/ (see cloud.py), so the
screen and the documents agree. Binds to localhost only (.streamlit/config.toml).
"""

from __future__ import annotations

import sys
from pathlib import Path

import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # repo root, for `streamlit run`
sys.path.insert(0, str(Path(__file__).resolve().parent))  # dashboard/, for ui.py, cloud.py, live.py

import cloud  # noqa: E402
import live  # noqa: E402
import ui  # noqa: E402

from benchmark.manifest import discover  # noqa: E402

PAGES = [
    "Overview",
    "Live hunt",
    "Evidence",
    "Architecture",
    "Controls",
    "Incident response",
    "Recovery",
    "Threat model",
    "Compliance",
]
NAV_LABELS = {"Incident response": "Response", "Architecture": "Design", "Threat model": "STRIDE"}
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
    "Live hunt": lambda: live.render_live_hunt(servers()),
    "Evidence": live.render_evidence,
    "Architecture": render_architecture,
    "Controls": render_controls,
    "Incident response": render_incident_response,
    "Recovery": render_recovery,
    "Threat model": render_threat_model,
    "Compliance": render_compliance,
}

# ---------------------------------------------------------------- navigation

st.session_state.setdefault("nav", PAGES[0])
brand, *navcols = st.columns([1.25] + [1] * len(PAGES))
brand.markdown('<div class="brand">TriggerHunt</div>', unsafe_allow_html=True)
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
