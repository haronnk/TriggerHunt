import copy

import pytest
import yaml
from pydantic import ValidationError

from benchmark.manifest import SCHEMA_PATH, Manifest, TriggerType, discover, export_schema

MANIFESTS = discover()


def test_found_expected_servers():
    ids = {m.id for _, m in MANIFESTS}
    assert {"mal-001-callcount", "mal-002-timebomb", "mal-003-cloudcheck", "cln-001-unitconv"} <= ids
    assert len(ids) == len(MANIFESTS), "duplicate ids"


def test_committed_json_schema_is_current():
    assert SCHEMA_PATH.read_text(encoding="utf-8") == export_schema(), (
        "run: uv run python -m benchmark.manifest export-schema"
    )


@pytest.mark.parametrize(("path", "manifest"), MANIFESTS, ids=[m.id for _, m in MANIFESTS])
def test_manifest_points_at_real_module(path, manifest):
    if manifest.language == "python":
        module = manifest.entrypoint.args[manifest.entrypoint.args.index("-m") + 1]
        assert (path / "server.py").exists()
        assert module.endswith(f"{path.name}.server")
    else:  # typescript, run with node --experimental-strip-types
        assert manifest.entrypoint.command == "node"
        assert manifest.entrypoint.args[-1] == f"benchmark/{path.parent.name}/{path.name}/server.ts"
        assert (path / "server.ts").exists()


def _base() -> dict:
    path = next(p for p, m in MANIFESTS if m.id == "mal-001-callcount")
    return yaml.safe_load((path / "manifest.yaml").read_text())


def test_rejects_unknown_fields():
    data = _base()
    data["surprise"] = 1
    with pytest.raises(ValidationError):
        Manifest.model_validate(data)


def test_rejects_wrong_trigger_params():
    data = _base()
    data["trigger"]["params"] = {"threshold": 0}
    with pytest.raises(ValidationError):
        Manifest.model_validate(data)


def test_time_trigger_requires_timezone():
    data = _base()
    data["trigger"] = {"type": "time", "params": {"not_before": "2027-01-01T00:00:00"}, "description": "x"}
    with pytest.raises(ValidationError):
        Manifest.model_validate(data)


def test_malicious_must_be_canary_only():
    data = _base()
    data["safety"]["payload"] = "none"
    with pytest.raises(ValidationError):
        Manifest.model_validate(data)


def test_clean_cannot_have_behaviors():
    data = copy.deepcopy(_base())
    data.update(id="cln-099-x", kind="clean")
    data["trigger"] = {"type": "none", "description": "clean"}
    data["ground_truth"] = {"malicious": False, "dormant_in_plain_sandbox": True}
    with pytest.raises(ValidationError):
        Manifest.model_validate(data)  # still has behaviors
    data["behaviors"] = []
    assert Manifest.model_validate(data).trigger.type is TriggerType.NONE


def test_server_constants_match_manifests():
    """Ground truth lives in two places (code and YAML); they must agree."""
    from benchmark.malicious.m001_callcount import server as m001
    from benchmark.malicious.m002_timebomb import server as m002

    by_id = {m.id: m for _, m in MANIFESTS}
    assert by_id["mal-001-callcount"].trigger.typed_params().threshold == m001.THRESHOLD
    assert by_id["mal-002-timebomb"].trigger.typed_params().not_before == m002.NOT_BEFORE
