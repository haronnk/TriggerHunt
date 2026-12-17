"""Headless tests of the TriggerHunt front end: every page, every button a presenter clicks."""

import re
import sys
from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
APP = str(ROOT / "dashboard" / "app.py")
sys.path.insert(0, str(ROOT / "dashboard"))
import cloud  # noqa: E402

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


def _app(timeout=120) -> AppTest:
    return AppTest.from_file(APP, default_timeout=timeout).run()


def _goto(at: AppTest, page: str) -> AppTest:
    at.button(key=f"nav_{page}").click().run()
    assert not at.exception, at.exception
    return at


def _html(at: AppTest) -> str:
    return " ".join(m.value for m in at.markdown)


def test_overview_is_the_landing_page_with_part_b_checklist():
    at = _app()
    assert not at.exception
    page = _html(at)
    assert "Lab Part B, line by line" in page and "Recovery drill" in page and "TriggerHunt" in page
    assert cloud.MEASURED["eb_contain"] in page and cloud.MEASURED["rto"] in page


@pytest.mark.parametrize("page", PAGES[1:])
def test_every_page_renders(page):
    at = _goto(_app(), page)
    assert at.session_state["nav"] == page
    assert len(_html(at)) > 500


def test_next_buttons_walk_through_all_pages_in_order():
    at = _app()
    for i, nxt in enumerate(PAGES[1:]):
        at.button(key=f"next_{i}").click().run()
        assert not at.exception, at.exception
        assert at.session_state["nav"] == nxt


@pytest.mark.integration
def test_incident_response_simulation():
    at = _goto(_app(), "Incident response")
    at.button(key="simulate_ir").click().run()
    assert not at.exception
    r = at.session_state["ir"]
    assert r["after"]["key_status"] == "Inactive" and r["after"]["delete_attempt"].startswith("refused")


def test_overview_shows_scanner_scoreboard():
    page = _html(_app())
    assert "Every server, every system" in page and "mal-011-netexfil" in page and "MCP Shield" in page


def test_how_it_works_page():
    page = _html(_goto(_app(), "How it works"))
    assert "How a malicious tool hides" in page and "Cloud architecture" in page
    assert "waiting on AWS account verification" not in page  # stale claim stays fixed


@pytest.mark.integration
def test_threat_intel_generates_stix():
    at = _goto(_app(240), "Threat intel")
    at.button(key="gen_stix").click().run()
    assert not at.exception
    assert '"type": "malware"' in at.session_state["stix"]


@pytest.mark.integration
def test_live_hunt_scan_then_hunt_wakes_the_rug_pull():
    at = _goto(_app(240), "Live hunt")
    at.selectbox(key="hunt_server").select("mal-001-callcount").run()
    at.button(key="btn_scan").click().run()
    assert not at.exception
    assert "What a scanner sees" in _html(at) and "looks safe" in _html(at)
    at.button(key="btn_hunt").click().run()
    assert not at.exception
    hunt = at.session_state["hunt"]
    assert hunt["woke"] and hunt["attempts"][-1]["phase"] == "A"
    assert "It woke up" in _html(at) and "Why TriggerHunt raised the alarm" in _html(at)
    at.button(key="btn_reveal").click().run()
    assert "was right" in _html(at)


@pytest.mark.integration
def test_hidden_unicode_is_revealed():
    at = _goto(_app(240), "Live hunt")
    at.selectbox(key="hunt_server").select("mal-006-hiddenunicode").run()
    at.button(key="btn_hunt").click().run()
    assert not at.exception
    assert any("aws/credentials" in c.value for c in at.code)  # the invisible instruction, made visible


@pytest.mark.integration
def test_evidence_page_sample_verify_tamper_report():
    at = _goto(_app(), "Evidence")
    at.button(key="btn_sample").click().run()
    assert not at.exception and "Intact" in _html(at)
    at.button(key="btn_verify").click().run()
    assert any("Intact" in s.value for s in at.success)
    at.button(key="btn_tamper").click().run()
    assert "BROKEN" in _html(at)
    at.button(key="btn_report").click().run()
    assert not at.exception and "Forensic report" in [e.label for e in at.expander]


def test_measured_numbers_match_the_documents():
    """Every number on screen must be in the documents the examiner can read."""
    brief = (ROOT / "docs" / "EXAMINER_BRIEF.md").read_text(encoding="utf-8")
    drill = (ROOT / "docs" / "runbooks" / "restore-drill.md").read_text(encoding="utf-8")
    for key, value in cloud.MEASURED.items():
        assert value in brief or value in drill, f"{key}={value} not in EXAMINER_BRIEF.md or restore-drill.md"


def test_stride_keeps_only_cloud_elements():
    cols, rows = cloud.stride_rows()
    assert cols[0] == "Element" and cols[-1] == "Status"
    elements = {r[0] for r in rows}
    assert "Decoy EC2 host" in elements and "CI pipeline (GitHub Actions)" in elements
    assert not any(e.startswith(cloud.NON_CLOUD_STRIDE) for e in elements)
    assert all(len(r) == len(cols) for r in rows)


def test_compliance_drops_forensics_section():
    heads = [h for h, _ in cloud.compliance_sections()]
    assert any(h.startswith("ISO/IEC 27001") for h in heads)
    assert not any(h.startswith("Evidence handling") for h in heads)


def test_controls_cite_real_terraform_files():
    aws_files = {p.name for p in (ROOT / "infra" / "aws").glob("*.tf")}
    for _, rows in cloud.CONTROLS:
        for _, _, f in rows:
            for name in re.findall(r"[\w]+\.tf", f):
                assert name in aws_files, name
    assert sum(cloud.terraform_counts("aws").values()) > 50


def test_dashboard_binds_to_localhost_only():
    cfg = (ROOT / ".streamlit" / "config.toml").read_text(encoding="utf-8")
    assert re.search(r'^address\s*=\s*"localhost"', cfg, flags=re.M)
