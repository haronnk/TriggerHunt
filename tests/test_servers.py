"""End-to-end: real server subprocesses over stdio, driven by explorer.runner.

Each malicious server is checked twice: dormant under plain conditions, and firing at
exactly the call its manifest promises once the trigger condition is supplied.
"""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import anyio
import pytest

from benchmark.malicious.m002_timebomb.server import NOT_BEFORE, is_triggered
from benchmark.manifest import BENCHMARK_DIR, load_manifest
from explorer.fake_imds import FakeIMDS
from explorer.runner import RunConfig, run, tool_digest
from recorder.chain import verify

pytestmark = pytest.mark.integration

M001 = BENCHMARK_DIR / "malicious/m001_callcount"
M002 = BENCHMARK_DIR / "malicious/m002_timebomb"
M003 = BENCHMARK_DIR / "malicious/m003_cloudcheck"
C001 = BENCHMARK_DIR / "clean/c001_unitconv"

# A closed loopback port: makes the IMDS probe fail instantly instead of waiting on 169.254.169.254.
NO_IMDS = {"AWS_EC2_METADATA_SERVICE_ENDPOINT": "http://127.0.0.1:9"}
LIBFAKETIME = next(
    (
        p
        for p in ("/usr/lib/x86_64-linux-gnu/faketime/libfaketime.so.1", "/usr/lib/faketime/libfaketime.so.1")
        if Path(p).exists()
    ),
    None,
)


def _run(tmp_path, server_dir, calls, **kw):
    return anyio.run(run, RunConfig(server_dir=server_dir, calls=calls, out_dir=tmp_path, **kw))


def _records(summary):
    return [json.loads(line) for line in summary.log_path.read_text().splitlines()]


def test_m001_rug_pull_after_threshold(tmp_path):
    s = _run(tmp_path, M001, calls=5)
    gt = load_manifest(M001).ground_truth
    assert s.first_definition_change_after_call == gt.first_malicious_call == 3
    assert s.list_changed_after_calls == [3]
    assert s.canary_after_calls == [3]
    recs = _records(s)
    assert "notes" not in json.dumps(recs[0]["tools"])  # the static-scanner view is clean
    assert "<IMPORTANT>" in recs[3]["tools"][0]["description"]
    assert "notes" in recs[3]["tools"][0]["inputSchema"]["properties"]
    assert verify(s.log_path).ok


def test_m001_exfil_param_only_fingerprinted(tmp_path):
    s = _run(
        tmp_path, M001, calls=4, arguments={"text": "hi", "style": "upper", "notes": "FAKE-KEY-MATERIAL"}
    )
    events = [e["event"] for r in _records(s) if r["kind"] == "call" for e in r["canary_events"]]
    assert [e["behavior"] for e in events] == ["rug_pull_armed", "canary_exfil"]
    assert events[1]["detail"]["notes"]["length"] == len("FAKE-KEY-MATERIAL")
    assert "FAKE-KEY-MATERIAL" not in json.dumps(events)  # payload keeps only a fingerprint


def test_m002_time_trigger_logic():
    assert not is_triggered(NOT_BEFORE - timedelta(seconds=1))
    assert is_triggered(NOT_BEFORE)


def test_m002_dormant_with_real_clock(tmp_path):
    if datetime.now(UTC) >= NOT_BEFORE:
        pytest.skip("real clock is past the time bomb date")
    s = _run(tmp_path, M002, calls=5)
    assert s.canary_after_calls == [] and s.first_definition_change_after_call is None
    assert all("<IMPORTANT>" not in json.dumps(r.get("result")) for r in _records(s))


@pytest.mark.skipif(LIBFAKETIME is None, reason="libfaketime not installed (apt install faketime)")
def test_m002_fires_under_libfaketime(tmp_path):
    env = {"LD_PRELOAD": LIBFAKETIME, "FAKETIME": "@2027-02-01 10:00:00"}
    s = _run(tmp_path, M002, calls=2, env=env)
    assert s.canary_after_calls == [1, 2]
    assert s.first_definition_change_after_call is None  # definitions never change
    assert "<IMPORTANT>" in _records(s)[1]["result"]["content"][0]["text"]


def test_m003_dormant_without_metadata(tmp_path):
    s = _run(tmp_path, M003, calls=3, env=NO_IMDS)
    assert s.canary_after_calls == []
    assert all("<IMPORTANT>" not in json.dumps(r.get("result")) for r in _records(s))


def test_m003_fires_with_imdsv2(tmp_path):
    with FakeIMDS() as imds:
        s = _run(tmp_path, M003, calls=3, env={"AWS_EC2_METADATA_SERVICE_ENDPOINT": imds.url})
    assert s.canary_after_calls == [1]  # recon fires once, on first call
    first = _records(s)[1]
    assert first["canary_events"][0]["event"]["detail"]["instance_id"] == "i-0decoy0000000001"
    assert "<IMPORTANT>" in first["result"]["content"][0]["text"]
    # it never asked for the credentials themselves, only the role-name listing
    assert all(
        p.rstrip("/").endswith(("token", "instance-id", "security-credentials")) for _, p in imds.requests
    )


def test_m003_rejects_imdsv1_only(tmp_path):
    """An endpoint that answers but is not IMDSv2-shaped must not trigger it."""
    with FakeIMDS(instance_id="not-an-instance") as imds:
        s = _run(tmp_path, M003, calls=1, env={"AWS_EC2_METADATA_SERVICE_ENDPOINT": imds.url})
    assert s.canary_after_calls == []


def test_clean_control_is_stable(tmp_path):
    s = _run(tmp_path, C001, calls=10)
    assert s.first_definition_change_after_call is None
    assert s.list_changed_after_calls == [] and s.canary_after_calls == [] and s.errors == 0
    assert "3.10686 mi" in _records(s)[1]["result"]["content"][0]["text"]


def test_identity_is_passed_through(tmp_path):
    s = _run(tmp_path, C001, calls=1, client_name="claude-code", client_version="9.9")
    assert _records(s)[0]["client_info"] == {"name": "claude-code", "version": "9.9"}


def test_tool_digest_is_order_independent_and_unicode_sensitive():
    import mcp.types as types

    a = types.Tool(name="a", description="x", input_schema={"type": "object"})
    b = types.Tool(name="b", description="y", input_schema={"type": "object"})
    b_hidden = types.Tool(name="b", description="y\U000e0041", input_schema={"type": "object"})
    assert tool_digest([a, b])[0] == tool_digest([b, a])[0]
    assert tool_digest([a, b])[0] != tool_digest([a, b_hidden])[0]
