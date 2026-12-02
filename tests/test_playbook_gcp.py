"""GCP containment logic with in-memory fakes (no GCP project needed)."""

import base64
import importlib
import json

import pytest

SA = "svc-backup-reader@demo-proj.iam.gserviceaccount.com"


class FakeKeys:
    def __init__(self, fail=False):
        self.keys = [
            {"name": f"projects/demo-proj/serviceAccounts/{SA}/keys/abc123", "disabled": False},
            {"name": f"projects/demo-proj/serviceAccounts/{SA}/keys/old999", "disabled": True},
        ]
        self.fail = fail

    def list_user_keys(self, sa_email):
        if self.fail:
            raise PermissionError("iam denied")
        return self.keys

    def disable_key(self, key_name):
        next(k for k in self.keys if k["name"] == key_name)["disabled"] = True


class FakeBucket:
    def __init__(self):
        self.objects = {}

    def put(self, bucket, name, body):
        self.objects[(bucket, name)] = json.loads(body)


@pytest.fixture
def gcp(monkeypatch):
    monkeypatch.setenv("CANARY_SA_EMAIL", SA)
    monkeypatch.setenv("EVIDENCE_BUCKET", "tg-backup")
    monkeypatch.setenv("PROJECT_ID", "demo-proj")
    import playbooks.gcp_containment.main as m

    return importlib.reload(m)


def _entry(email=SA):
    return {
        "insertId": "x1",
        "timestamp": "2026-12-01T10:00:00Z",
        "protoPayload": {
            "serviceName": "storage.googleapis.com",
            "methodName": "storage.buckets.list",
            "authenticationInfo": {
                "principalEmail": email,
                "serviceAccountKeyName": "//iam.googleapis.com/x/keys/abc123",
            },
            "requestMetadata": {"callerIp": "198.51.100.7", "callerSuppliedUserAgent": "gcloud"},
            "status": {"code": 7},
        },
    }


def test_disables_active_keys_and_records(gcp):
    keys, bucket = FakeKeys(), FakeBucket()
    inc = gcp.handle(_entry(), keys, bucket)
    assert inc["canary_call"]["key_name"] == "abc123" and inc["canary_call"]["status"] == 7
    assert inc["timeline"][0] == {
        **inc["timeline"][0],
        "step": "disable_keys",
        "ok": True,
        "disabled": ["abc123"],
    }
    assert all(k["disabled"] for k in keys.keys)
    assert ("tg-backup", f"incidents/{inc['incident_id']}.json") in bucket.objects


def test_ignores_other_principals(gcp):
    keys = FakeKeys()
    assert gcp.handle(_entry("alice@example.com"), keys, FakeBucket()) == {"incident_id": None}
    assert keys.keys[0]["disabled"] is False


def test_failure_is_recorded_not_raised(gcp):
    inc = gcp.handle(_entry(), FakeKeys(fail=True), FakeBucket())
    assert inc["timeline"][0]["ok"] is False and "iam denied" in inc["timeline"][0]["error"]


def test_pubsub_decoding(gcp):
    data = {"message": {"data": base64.b64encode(json.dumps(_entry()).encode()).decode()}}
    assert gcp.decode_pubsub(data)["insertId"] == "x1"
