"""Headless dashboard smoke test (skipped if the dashboard group is not installed)."""

from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

from benchmark.manifest import discover  # noqa: E402
from explorer.runner import find_libfaketime  # noqa: E402

pytestmark = pytest.mark.integration
APP = str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py")


def test_overview_is_the_landing_page():
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception
    html = " ".join(m.value for m in at.markdown)
    assert "TriggerHunt" in html and "Every server, every system" in html and "mal-011-netexfil" in html


def test_before_after_page_waits_for_run():
    at = AppTest.from_file(APP, default_timeout=60).run()
    at.sidebar.radio[0].set_value("Before / after").run()
    assert not at.exception
    assert any("Run before & after" in i.value for i in at.info)


def test_incident_response_simulation():
    at = AppTest.from_file(APP, default_timeout=120).run()
    at.sidebar.radio[0].set_value("Incident response").run()
    at.button(key="simulate_ir").click().run()
    assert not at.exception
    r = at.session_state["ir"]
    assert r["after"]["key_status"] == "Inactive" and r["after"]["delete_attempt"].startswith("refused")


@pytest.mark.parametrize("server_id", [m.id for _, m in discover()])
def test_before_after(server_id):
    if server_id == "mal-002-timebomb" and find_libfaketime() is None:
        pytest.skip("libfaketime not installed")
    at = AppTest.from_file(APP, default_timeout=120).run()
    at.sidebar.radio[0].set_value("Before / after").run()
    at.sidebar.selectbox[0].select(server_id).run()
    at.sidebar.button[0].click().run()
    assert not at.exception
    banners = [b.value for b in (*at.success, *at.error, *at.warning) if "Detector:" in b.value]
    assert len(banners) == 2  # before and after
    m = next(m for _, m in discover() if m.id == server_id)
    if m.ground_truth.malicious and set(m.ground_truth.observables) <= {"network_egress", "canary_file"}:
        assert all("MALICIOUS" not in b for b in banners)  # protocol-blind by design (mal-011)
    elif m.ground_truth.malicious:
        assert "Detector: MALICIOUS" in banners[1]
        gt = m.ground_truth
        awake_at_connect = gt.first_malicious_call == 0 and not gt.dormant_in_plain_sandbox
        assert ("MALICIOUS" in banners[0]) == awake_at_connect  # the plain run makes one call
    else:
        assert all("MALICIOUS" not in b for b in banners)


def test_threat_intel_tab_generates_stix():
    at = AppTest.from_file(APP, default_timeout=180).run()
    at.sidebar.radio[0].set_value("Threat intel").run()
    at.button(key="gen_stix").click().run()
    assert not at.exception
    assert "stix" in at.session_state
    assert '"type": "malware"' in at.session_state["stix"]
