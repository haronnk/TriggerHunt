"""GCP containment: canary service-account key used -> disable key, record, alert.

Wiring (infra/gcp/detection.tf): Cloud Audit Logs -> log sink (filter: principalEmail is the
canary SA) -> Pub/Sub topic -> this Cloud Function (2nd gen, Pub/Sub/Eventarc trigger).
A separate log-based metric + Cloud Monitoring alert policy emails the team independently,
so alerting still works if this function fails.

Steps, each timed:
  1. disable_keys   disable every user-managed key of the canary service account
  2. record         incident JSON into the retention-locked backup/evidence bucket
The canary SA has no IAM roles, so there is nothing to quarantine on the GCP side; the
decoy compute lives in AWS.
"""

from __future__ import annotations

import base64
import json
import os
import time
from datetime import UTC, datetime
from typing import Any, Protocol

CANARY_SA_EMAIL = os.environ.get("CANARY_SA_EMAIL", "")
EVIDENCE_BUCKET = os.environ.get("EVIDENCE_BUCKET", "")
PROJECT_ID = os.environ.get("PROJECT_ID", "")


class KeyAdmin(Protocol):
    def list_user_keys(self, sa_email: str) -> list[dict]: ...
    def disable_key(self, key_name: str) -> None: ...


class Recorder(Protocol):
    def put(self, bucket: str, name: str, body: str) -> None: ...


# ------------------------------------------------------------------ parsing


def decode_pubsub(cloud_event_data: dict) -> dict:
    """A log sink publishes each LogEntry as base64 JSON in message.data."""
    return json.loads(base64.b64decode(cloud_event_data["message"]["data"]))


def canary_use(entry: dict) -> dict | None:
    payload = entry.get("protoPayload") or {}
    auth = payload.get("authenticationInfo") or {}
    if not CANARY_SA_EMAIL or auth.get("principalEmail") != CANARY_SA_EMAIL:
        return None
    req = payload.get("requestMetadata") or {}
    return {
        "timestamp": entry.get("timestamp"),
        "service": payload.get("serviceName"),
        "method": payload.get("methodName"),
        "caller_ip": req.get("callerIp"),
        "user_agent": req.get("callerSuppliedUserAgent"),
        "key_name": (auth.get("serviceAccountKeyName") or "").split("/")[-1] or None,
        "status": (payload.get("status") or {}).get("code"),
        "insert_id": entry.get("insertId"),
    }


# ------------------------------------------------------------------ core


def handle(entry: dict, keys: KeyAdmin, recorder: Recorder | None) -> dict:
    use = canary_use(entry)
    if use is None:
        return {"incident_id": None}
    t0 = time.time()
    now = datetime.now(UTC)
    incident_id = f"gcp-inc-{now.strftime('%Y%m%dT%H%M%SZ')}-{int(t0 * 1000) % 100000:05d}"
    timeline: list[dict] = []

    s = time.time()
    try:
        disabled = []
        for k in keys.list_user_keys(CANARY_SA_EMAIL):
            if not k.get("disabled"):
                keys.disable_key(k["name"])
                disabled.append(k["name"].split("/")[-1])
        timeline.append(
            {
                "step": "disable_keys",
                "ok": True,
                "disabled": disabled,
                "ms": round((time.time() - s) * 1000, 1),
            }
        )
    except Exception as exc:  # noqa: BLE001 - keep going, record the failure
        timeline.append({"step": "disable_keys", "ok": False, "error": repr(exc)})

    first = (
        datetime.fromisoformat(use["timestamp"].replace("Z", "+00:00")).timestamp()
        if use.get("timestamp")
        else None
    )
    incident = {
        "incident_id": incident_id,
        "cloud": "gcp",
        "project": PROJECT_ID,
        "kind": "canary-credential-use",
        "canary_call": use,
        "received_at": now.isoformat(),
        "time_to_contain_s": round(time.time() - first, 1) if first else None,
        "timeline": timeline,
    }
    if recorder and EVIDENCE_BUCKET:
        name = f"incidents/{incident_id}.json"
        try:
            recorder.put(EVIDENCE_BUCKET, name, json.dumps(incident, indent=2))
            timeline.append({"step": "record", "ok": True, "object": name})
        except Exception as exc:  # noqa: BLE001
            timeline.append({"step": "record", "ok": False, "error": repr(exc)})
    return incident


# ------------------------------------------------------------------ real clients (only in GCP)


class _IamKeys:
    def __init__(self) -> None:
        from google.cloud import iam_admin_v1  # imported lazily: not needed for tests

        self._c = iam_admin_v1.IAMClient()
        self._t = iam_admin_v1

    def list_user_keys(self, sa_email: str) -> list[dict]:
        req = self._t.ListServiceAccountKeysRequest(
            name=f"projects/-/serviceAccounts/{sa_email}",
            key_types=[self._t.ListServiceAccountKeysRequest.KeyType.USER_MANAGED],
        )
        return [
            {"name": k.name, "disabled": k.disabled}
            for k in self._c.list_service_account_keys(request=req).keys
        ]

    def disable_key(self, key_name: str) -> None:
        self._c.disable_service_account_key(request={"name": key_name})


class _GcsRecorder:
    def __init__(self) -> None:
        from google.cloud import storage

        self._c = storage.Client()

    def put(self, bucket: str, name: str, body: str) -> None:
        self._c.bucket(bucket).blob(name).upload_from_string(body, content_type="application/json")


def entrypoint(cloud_event: Any) -> None:  # Cloud Functions (2nd gen) entry point
    entry = decode_pubsub(cloud_event.data)
    result: Any = handle(entry, _IamKeys(), _GcsRecorder())
    print(json.dumps(result, default=str))  # structured log line in Cloud Logging
