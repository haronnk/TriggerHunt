"""Headless tests of the presentation front end: every page, every button a presenter clicks."""

from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

pytestmark = pytest.mark.integration
APP = str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py")


def _app(timeout=120) -> AppTest:
    return AppTest.from_file(APP, default_timeout=timeout).run()


def _goto(at: AppTest, page: str) -> AppTest:
    at.button(key=f"nav_{page}").click().run()
    assert not at.exception, at.exception
    return at


def _html(at: AppTest) -> str:
    return " ".join(m.value for m in at.markdown)


def test_overview_is_the_landing_page_and_links_to_the_hunt():
    at = _app()
    assert not at.exception
    assert "Every server, every system" in _html(at) and "mal-011-netexfil" in _html(at)
    at.button(key="next_how").click().run()
    assert at.session_state["nav"] == "How it works"
    assert "How a malicious tool hides" in _html(at) and "Cloud architecture" in _html(at)
    at.button(key="next_hunt").click().run()
    assert at.session_state["nav"] == "Live hunt"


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
    assert "TriggerHunt was <b>right</b>" in _html(at) or "was right" in _html(at)


def test_hidden_unicode_is_revealed():
    at = _goto(_app(240), "Live hunt")
    at.selectbox(key="hunt_server").select("mal-006-hiddenunicode").run()
    at.button(key="btn_hunt").click().run()
    assert not at.exception
    assert any("aws/credentials" in c.value for c in at.code)  # the invisible instruction, made visible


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


def test_incident_response_simulation():
    at = _goto(_app(), "Incident response")
    at.button(key="simulate_ir").click().run()
    assert not at.exception
    r = at.session_state["ir"]
    assert r["after"]["key_status"] == "Inactive" and r["after"]["delete_attempt"].startswith("refused")


def test_threat_intel_generates_stix():
    at = _goto(_app(240), "Threat intel")
    at.button(key="gen_stix").click().run()
    assert not at.exception
    assert '"type": "malware"' in at.session_state["stix"]
