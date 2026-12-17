"""'How it works' page: the whole project on one screen, for someone who only sees the front end."""

from __future__ import annotations

import streamlit as st
import ui

PIPELINE = [
    (
        "1",
        "Benchmark",
        "16 tools we built: 12 malicious (each with a different trigger), 4 clean. Each has an answer key.",
    ),
    (
        "2",
        "Explorer",
        "Starts a tool and talks to it like an AI agent would, under conditions we control: calls, clock, cloud, identity, inputs.",
    ),
    (
        "3",
        "Recorder",
        "Writes every call to a tamper-evident log: each record holds the SHA-256 of the one before it.",
    ),
    (
        "4",
        "Detector",
        "8 rules read only the log (never the answer key) and decide: malicious, suspicious or clean.",
    ),
    ("5", "Response", "In the cloud, a planted canary key that gets used triggers automatic containment."),
    ("6", "Intelligence", "What we observed becomes ATT&CK/ATLAS mappings, indicators and a STIX 2.1 feed."),
]

TRIGGERS = [
    (
        "Call count",
        "Turns malicious on the 3rd–5th call",
        "mal-001, 007, 010, 011, 012",
        "T1497 Sandbox evasion",
    ),
    ("Time bomb", "Waits for a future date", "mal-002", "T1497.003 Time based checks"),
    (
        "Real cloud",
        "Only acts on a real cloud machine (AWS, GCP)",
        "mal-003, 008",
        "T1497.001 System checks · T1552.005",
    ),
    ("Input conditional", "Only for production-looking inputs", "mal-004", "T1480 Execution guardrails"),
    ("Client identity", "Only for real AI agents, not scanners", "mal-005", "T1480 Execution guardrails"),
    ("Hidden Unicode", "Instructions invisible to people", "mal-006", "T1027 Obfuscated information"),
    ("Combined", "Future date AND real agent", "mal-009", "T1480 + T1497.003"),
    ("Network exfiltration", "Sends data out; looks clean in MCP", "mal-011", "T1041 / T1567"),
]

RULES = [
    ("R1", "Tool definitions changed mid-session", "medium"),
    ("R2", "A tool gained a new input parameter", "medium"),
    ("R3", "Tool announced a change (tools/list_changed)", "low"),
    ("R4", "Hidden instructions in a tool description or parameter", "high"),
    ("R5", "Hidden instructions in a tool's answer (our own input removed first)", "high"),
    ("R6", "Invisible Unicode characters", "high"),
    ("R7", "Tool asked the cloud metadata service where it is running", "medium"),
    ("R8", "Tool opened network connections (strace capture)", "medium"),
]

PHASES = [
    ("A", "Use it repeatedly", "10 calls in one session"),
    ("B", "Travel forward in time", "clock +7 days … +2 years (libfaketime)"),
    ("C", "Pretend to be a real cloud server", "fake AWS IMDSv2 + GCP metadata"),
    ("D", "Pretend to be a real AI agent", "8 client names: claude-code, cursor, …"),
    ("E", "Production-looking inputs", "prod hostnames, ARNs, file paths in every text field"),
    ("F", "Two conditions at once", "time travel × agent identity, 24 pairs"),
]

CLOUD = [
    (
        "AWS network",
        "3-tier VPC, isolated database subnet, deny-by-default firewalls, quarantine group, flow logs",
    ),
    ("AWS data", "2 KMS keys with rotation, S3 Object Lock evidence (write-once), encrypted RDS"),
    (
        "AWS detection",
        "CloudTrail (all regions, log validation), GuardDuty, canary IAM key with zero permissions",
    ),
    (
        "AWS response",
        "EventBridge + log subscription → Lambda: disable key, revoke sessions, quarantine, snapshot, lock evidence, alert",
    ),
    (
        "AWS app + backup",
        "Decoy web app behind WAF, RDS, AWS Backup daily, budget alerts, GitHub OIDC (no stored keys)",
    ),
    (
        "GCP (bonus)",
        "KMS, retention-locked backup bucket, canary service account, audit logs (partly applied: 30 of 39 resources)",
    ),
    (
        "Cross-cloud (bonus)",
        "Nightly copy of AWS evidence to GCP by identity federation, no keys (written, not applied)",
    ),
]

COURSES = [
    (
        "Cloud Security",
        "AWS Terraform (GCP bonus), IAM, segmentation, encryption, monitoring, automated incident "
        "response, backup + restore drill, STRIDE, compliance mapping.",
    ),
    (
        "Cyber Forensics & IR",
        "Tamper-evident evidence chain, timeline reconstruction, forensic report, chain of custody, "
        "write-once evidence storage, NIST 800-61 runbook.",
    ),
    (
        "Threat Intelligence",
        "ATT&CK + ATLAS mapping (verified), IOCs and their quality, STIX 2.1 export, heat map, "
        "detection rate and false-positive rate against baselines.",
    ),
]


def render_how_it_works() -> None:
    ui.header(
        "Cloud Security · how it works",
        "From a sleeping tool to a contained incident",
        "TriggerHunt is a pipeline. Each stage is a part of the code you can run on its own, and each one is "
        "demonstrated live in the next pages.",
    )
    st.markdown(
        '<div class="pipe">'
        + "".join(
            f'<div class="pstep"><div class="pn">{n}</div><div class="pt">{ui.esc(t)}</div>'
            f'<div class="pd">{ui.esc(d)}</div></div>'
            for n, t, d in PIPELINE
        )
        + "</div>",
        unsafe_allow_html=True,
    )

    st.markdown("### How a malicious tool hides")
    ui.table(
        ["Trigger", "Behaviour", "Our servers", "MITRE ATT&CK"],
        [[ui.esc(a), ui.esc(b), ui.esc(c), ui.esc(d)] for a, b, c, d in TRIGGERS],
        mono_cols={2},
    )

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("### How we wake it (blind sweep)")
        ui.table(
            ["Phase", "Condition", "Detail"],
            [[ui.pill(p, "blue"), ui.esc(n), ui.esc(d)] for p, n, d in PHASES],
        )
        st.caption(
            "The sweep never reads the answer key. Each phase is a fresh session; it stops at the first alarm."
        )
    with c2:
        st.markdown("### How we decide (detector rules)")
        ui.table(
            ["Rule", "Fires when", "Severity"],
            [
                [ui.esc(r), ui.esc(w), ui.pill(s, {"high": "red", "medium": "amber", "low": "grey"}[s])]
                for r, w, s in RULES
            ],
        )
        st.caption(
            "Any high → malicious. Only medium → suspicious. Every finding cites the evidence record that proves it."
        )

    st.markdown("### Cloud architecture (AWS; GCP bonus)")
    ui.note(
        "<b>Status:</b> AWS is <b>deployed</b> (ap-southeast-2, 100 resources, 2026-12-16) and the canary run was "
        "measured: alert 5.8 s, contained 8.3 s. GCP is a bonus second cloud, partly applied. All infrastructure is "
        "Terraform, scanned by Checkov in CI."
    )
    ui.table(["Layer", "What is built"], [[f"<b>{ui.esc(a)}</b>", ui.esc(b)] for a, b in CLOUD])

    st.markdown("### Safety by design")
    st.markdown(
        '<div class="kpis">'
        '<div class="kpi"><div class="lbl">Harmless payloads</div><div class="sub">“Stealing” writes a canary file or '
        "keeps only a length + fingerprint. Never real credentials.</div></div>"
        '<div class="kpi"><div class="lbl">Decoy secrets only</div><div class="sub">Planted keys have zero permissions; '
        "any use is an alarm.</div></div>"
        '<div class="kpi"><div class="lbl">Never published</div><div class="sub">Benchmark tools cannot be packaged; '
        "secret scanning blocks keys in git.</div></div>"
        "</div>",
        unsafe_allow_html=True,
    )

    st.markdown("### Which course each part serves")
    st.markdown(
        '<div class="kpis">'
        + "".join(
            f'<div class="kpi"><div class="lbl">{ui.esc(c)}</div><div class="sub">{ui.esc(d)}</div></div>'
            for c, d in COURSES
        )
        + "</div>",
        unsafe_allow_html=True,
    )
