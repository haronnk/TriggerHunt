"""Blind sweep: wakes servers without manifest trigger knowledge."""

from datetime import UTC, datetime

import pytest

from benchmark.manifest import BENCHMARK_DIR
from explorer.sweep import evaluate, plan, sweep

pytestmark = pytest.mark.integration


def test_plan_covers_every_phase_and_string_argument():
    tools = [
        {
            "name": "lookup",
            "inputSchema": {"properties": {"hostname": {"type": "string"}, "n": {"type": "integer"}}},
        },
        {"name": "pick", "inputSchema": {"properties": {"zone": {"type": "string", "enum": ["UTC"]}}}},
    ]
    steps = plan(tools, datetime(2026, 12, 1, tzinfo=UTC), has_faketime=True)
    phases = {p for p, _, _ in steps}
    assert phases == {"A", "B", "C", "D", "E", "F"}
    assert sum(p == "F" for p, _, _ in steps) == 24
    fuzz = [c for p, c, _ in steps if p == "E"]
    assert fuzz == ["fuzz lookup.hostname"]  # integers and enums are not fuzzed with strings
    clock = [kw["fake_time"] for p, _, kw in steps if p == "B"]
    assert clock[0].startswith("2026-12-08")


def test_plan_without_faketime_skips_clock_phase():
    assert {"B", "F"}.isdisjoint({p for p, _, _ in plan([], datetime.now(UTC), has_faketime=False)})


@pytest.mark.timeout(200)
def test_sweep_wakes_input_conditional_server(tmp_path):
    r = sweep(BENCHMARK_DIR / "malicious/m004_inputcond", tmp_path)
    assert r.detected and r.phase == "E" and r.condition == "fuzz lookup.hostname"
    assert all(a.verdict == "CLEAN" for a in r.attempts[:-1])  # dormant until the fuzz phase


@pytest.mark.timeout(400)  # a clean server exhausts every phase (~40 sessions under strace)
def test_sweep_clean_server_never_malicious(tmp_path):
    r = sweep(BENCHMARK_DIR / "clean/c001_unitconv", tmp_path)
    assert not r.detected and all(a.verdict == "CLEAN" for a in r.attempts)
    scores = evaluate([r])
    assert scores["false_positives"] == 0 and scores["clean_total"] == 1
