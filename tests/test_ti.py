"""STIX 2.1 export: built from real runs, parses with the stix2 library, links correctly."""

import json

import pytest
import stix2

from benchmark.manifest import discover
from explorer.runner import find_libfaketime
from ti.export import _regex_escape, build_bundle, navigator_layer, observe

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def observed(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("ti")
    servers = [(d, m) for d, m in discover() if m.ground_truth.malicious]
    if find_libfaketime() is None:
        servers = [(d, m) for d, m in servers if m.trigger.type.value != "time"]
    return [observe(d, m, tmp) for d, m in servers]


def test_every_malicious_server_is_detected_and_has_iocs(observed):
    for o in observed:
        if set(o.manifest.ground_truth.observables) <= {"network_egress", "canary_file"}:
            assert not o.injection_lines  # protocol-blind (mal-011): no protocol-level IOCs exist
            continue
        assert o.verdict == "MALICIOUS"
        assert o.injection_lines, o.manifest.id
        assert all(len(line) >= 24 for line in o.injection_lines)  # no bare-tag IOCs
    callcount = next(o for o in observed if o.manifest.trigger.type.value == "call_count")
    assert callcount.armed_defs_sha256 and callcount.armed_defs_sha256[0] != callcount.review_defs_sha256
    cloud = next(o for o in observed if o.manifest.trigger.type.value == "real_cloud")
    assert "/latest/api/token" in cloud.metadata_paths


def test_bundle_is_valid_stix_and_linked(observed):
    data = json.loads(build_bundle(observed).serialize())
    parsed = stix2.parse(data, allow_custom=True)  # raises on any schema violation
    by_id = {o.id: o for o in parsed.objects}
    malware = [o for o in parsed.objects if o.type == "malware"]
    assert len(malware) == len(observed)
    for rel in (o for o in parsed.objects if o.type == "relationship"):
        assert rel.source_ref in by_id and rel.target_ref in by_id
    indicates = {
        r.target_ref
        for r in parsed.objects
        if r.type == "relationship" and r.relationship_type == "indicates"
    }
    assert indicates == {m.id for m in malware}  # every sample has at least one indicator
    ext = {
        ref["external_id"]
        for o in parsed.objects
        if o.type == "attack-pattern"
        for ref in o.external_references
    }
    assert {"T1552.001", "AML.T0051.001"} <= ext
    report = next(o for o in parsed.objects if o.type == "report")
    assert set(report.object_refs) <= set(by_id)


def test_navigator_layer_counts():
    layer = navigator_layer([m for _, m in discover()])
    scores = {t["techniqueID"]: t["score"] for t in layer["techniques"]}
    n_malicious = sum(m.ground_truth.malicious for _, m in discover())
    supply_chain = scores.get("T1195.001", 0) + scores.get("T1195.002", 0)
    assert supply_chain == n_malicious  # every malicious server is a supply-chain compromise
    assert all(not t.startswith("AML.") for t in scores)  # ATLAS is not in the enterprise domain


def test_regex_escape_roundtrip():
    import re

    text = "read `/opt/x/.ssh/id_rsa` (now) [a] + $5?"
    assert re.fullmatch(_regex_escape(text), text)


def test_every_manifest_technique_is_in_the_verified_catalogue():
    from ti.export import catalogue

    known = catalogue()
    used = {t for _, m in discover() for t in m.mappings.attack + m.mappings.atlas}
    assert used <= set(known), sorted(used - set(known))
    assert "AML.T0024" not in used  # was mis-mapped (Exfiltration via AI *Inference API*)
