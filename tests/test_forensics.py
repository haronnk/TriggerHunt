"""Forensic report + Object Lock upload."""

import json

import anyio
import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from benchmark.manifest import BENCHMARK_DIR
from explorer.runner import RunConfig, run
from recorder.forensic_report import build, write
from recorder.upload import upload

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def m001_run(tmp_path_factory):
    out = tmp_path_factory.mktemp("runs")
    return anyio.run(
        run, RunConfig(server_dir=BENCHMARK_DIR / "malicious/m001_callcount", calls=4, out_dir=out)
    )


def test_report_contents(m001_run):
    manifest, md = build(m001_run.run_dir, examiner="tester", case_id="CASE-T1")
    assert manifest["evidence_log_chain"]["ok"]
    paths = {f["path"] for f in manifest["files"]}
    assert {"evidence.jsonl", "summary.json", "server.stderr.log"} <= paths
    assert any(p.startswith("canary/") for p in paths)
    assert "verdict **MALICIOUS**" in md
    assert "| 3 |" in md and "**yes**" in md  # step 3 shows the definition change
    assert "ground truth only" in md
    assert "CASE-T1" in md and "tester" in md


def test_tampered_log_stops_analysis(m001_run, tmp_path):
    import shutil

    copy = tmp_path / m001_run.run_dir.name
    shutil.copytree(m001_run.run_dir, copy)
    log = copy / "evidence.jsonl"
    lines = log.read_text().splitlines()
    rec = json.loads(lines[2])
    rec["tool"] = "something_else"
    lines[2] = json.dumps(rec)
    log.write_text("\n".join(lines) + "\n")
    manifest, md = build(copy)
    assert not manifest["evidence_log_chain"]["ok"]
    assert "FAILED VERIFICATION" in md and "## 3. Timeline" not in md


def test_upload_to_object_lock_bucket(m001_run, monkeypatch):
    write(m001_run.run_dir, "tester", "CASE-T2")
    for k, v in {
        "AWS_ACCESS_KEY_ID": "x",
        "AWS_SECRET_ACCESS_KEY": "x",
        "AWS_DEFAULT_REGION": "ap-south-1",
    }.items():
        monkeypatch.setenv(k, v)
    with mock_aws():
        s3 = boto3.client("s3")
        s3.create_bucket(
            Bucket="th-evidence",
            ObjectLockEnabledForBucket=True,
            CreateBucketConfiguration={"LocationConstraint": "ap-south-1"},
        )
        s3.put_object_lock_configuration(
            Bucket="th-evidence",
            ObjectLockConfiguration={
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1}},
            },
        )
        items = upload(m001_run.run_dir, "th-evidence", s3)
        assert items[-1]["key"].endswith("evidence-manifest.json")  # manifest uploaded last
        key = next(i["key"] for i in items if i["key"].endswith("evidence.jsonl"))
        head = s3.head_object(Bucket="th-evidence", Key=key)
        assert head["ObjectLockMode"] == "GOVERNANCE"
        with pytest.raises(ClientError):  # locked: cannot delete this version without bypass
            s3.delete_object(Bucket="th-evidence", Key=key, VersionId=head["VersionId"])
