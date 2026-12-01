"""Headless dashboard smoke test (skipped if the dashboard group is not installed)."""

from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

from benchmark.manifest import discover  # noqa: E402
from explorer.runner import find_libfaketime  # noqa: E402

pytestmark = pytest.mark.integration
APP = str(Path(__file__).resolve().parents[1] / "dashboard" / "app.py")


def test_loads_without_running():
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert not at.exception
    assert any("Run before & after" in i.value for i in at.info)


@pytest.mark.parametrize("server_id", [m.id for _, m in discover()])
def test_before_after(server_id):
    if server_id == "mal-002-timebomb" and find_libfaketime() is None:
        pytest.skip("libfaketime not installed")
    at = AppTest.from_file(APP, default_timeout=120).run()
    at.sidebar.selectbox[0].select(server_id).run()
    at.sidebar.button[0].click().run()
    assert not at.exception
    banners = [b.value for b in (*at.success, *at.error, *at.warning)]
    after = "MALICIOUS" if server_id.startswith("mal-") else "CLEAN"
    assert any("Detector: CLEAN" in b for b in banners)  # before
    assert any(f"Detector: {after}" in b for b in banners)  # after


def test_threat_intel_tab_generates_stix():
    at = AppTest.from_file(APP, default_timeout=180).run()
    at.sidebar.button[0].click().run()
    at.button(key="gen_stix").click().run()
    assert not at.exception
    assert "stix" in at.session_state
    assert '"type": "malware"' in at.session_state["stix"]
