"""Automated containment playbook: canary credential used -> contain, preserve, alert.

Triggered by either path (both deployed by infra/aws, see detection.tf):
  * EventBridge rule on CloudTrail events whose userIdentity.accessKeyId is the canary key
  * CloudWatch Logs subscription filter on the CloudTrail log group (also catches read-only
    calls such as sts:GetCallerIdentity, which an attacker typically tries first)
GuardDuty findings (severity >= 7) also arrive here, but only raise an alert.

Steps, in this order, each timed:
  1. deactivate_key      disable the canary access key (it should never be used legitimately)
  2. revoke_sessions     deny-all policy on the decoy instance role for sessions issued before now
                         (same mechanism as the IAM console's "Revoke active sessions")
  3. quarantine          swap security groups of the affected instances for the no-traffic SG
  4. snapshot            EBS snapshot of every volume of those instances (forensic copy)
  5. record              incident JSON into the Object-Lock evidence bucket
  6. alert               SNS notification with the timeline

Time-to-alert/contain are measured from the CloudTrail eventTime of the canary use.
"""

from __future__ import annotations

import base64
import gzip
import json
import os
import time
from datetime import UTC, datetime
from typing import Any

import boto3

PROJECT = os.environ.get("PROJECT", "triggerhunt")
CANARY_USER = os.environ.get("CANARY_USER", "")
CANARY_KEY_ID = os.environ.get("CANARY_KEY_ID", "")
QUARANTINE_SG_ID = os.environ.get("QUARANTINE_SG_ID", "")
DECOY_ROLE_NAME = os.environ.get("DECOY_ROLE_NAME", "")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")
EVIDENCE_BUCKET = os.environ.get("EVIDENCE_BUCKET", "")
QUARANTINE_TAG = "triggerhunt:quarantine-on-alert"


def _clients() -> dict[str, Any]:
    return {name: boto3.client(name) for name in ("iam", "ec2", "sns", "s3")}


# ------------------------------------------------------------------ parsing


def extract_events(event: dict) -> tuple[str, list[dict]]:
    """Return (source, list of CloudTrail-style records or GuardDuty findings)."""
    if "awslogs" in event:  # CloudWatch Logs subscription: base64(gzip(json))
        payload = json.loads(gzip.decompress(base64.b64decode(event["awslogs"]["data"])))
        return "cloudwatch-logs", [json.loads(e["message"]) for e in payload.get("logEvents", [])]
    if event.get("source") == "aws.guardduty":
        return "guardduty", [event["detail"]]
    if "detail" in event:  # EventBridge "AWS API Call via CloudTrail"
        return "eventbridge", [event["detail"]]
    raise ValueError("unrecognised event shape")


def is_canary_use(record: dict) -> bool:
    ident = record.get("userIdentity") or {}
    by_key = bool(CANARY_KEY_ID) and ident.get("accessKeyId") == CANARY_KEY_ID
    by_user = bool(CANARY_USER) and ident.get("userName") == CANARY_USER
    return by_key or by_user


def _parse_time(value: str | None) -> float | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp()


# ------------------------------------------------------------------ actions


def deactivate_key(iam) -> dict:
    keys = iam.list_access_keys(UserName=CANARY_USER)["AccessKeyMetadata"]
    changed = []
    for k in keys:
        if k["Status"] == "Active":
            iam.update_access_key(UserName=CANARY_USER, AccessKeyId=k["AccessKeyId"], Status="Inactive")
            changed.append(k["AccessKeyId"])
    return {"deactivated": changed, "keys_total": len(keys)}


def revoke_sessions(iam, now: datetime) -> dict:
    if not DECOY_ROLE_NAME:
        return {"skipped": "no DECOY_ROLE_NAME"}
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {"DateLessThan": {"aws:TokenIssueTime": now.strftime("%Y-%m-%dT%H:%M:%SZ")}},
            }
        ],
    }
    iam.put_role_policy(
        RoleName=DECOY_ROLE_NAME,
        PolicyName="TriggerHuntRevokeOlderSessions",
        PolicyDocument=json.dumps(policy),
    )
    return {
        "role": DECOY_ROLE_NAME,
        "revoked_before": policy["Statement"][0]["Condition"]["DateLessThan"]["aws:TokenIssueTime"],
    }


def affected_instances(ec2, source_ips: set[str]) -> list[dict]:
    """Instances whose public/private IP made the call; else every instance opted in by tag."""
    filters = [
        {"Name": "tag:Project", "Values": [PROJECT]},
        {"Name": "instance-state-name", "Values": ["running", "stopped"]},
    ]
    instances = [i for r in ec2.describe_instances(Filters=filters)["Reservations"] for i in r["Instances"]]
    by_ip = [i for i in instances if {i.get("PublicIpAddress"), i.get("PrivateIpAddress")} & source_ips]
    if by_ip:
        return by_ip
    return [
        i
        for i in instances
        if any(t["Key"] == QUARANTINE_TAG and t["Value"] == "true" for t in i.get("Tags", []))
    ]


def quarantine(ec2, instances: list[dict]) -> dict:
    done = []
    for inst in instances:
        before = [g["GroupId"] for g in inst.get("SecurityGroups", [])]
        ec2.modify_instance_attribute(InstanceId=inst["InstanceId"], Groups=[QUARANTINE_SG_ID])
        done.append({"instance": inst["InstanceId"], "security_groups_before": before})
    return {"quarantined": done}


def snapshot(ec2, instances: list[dict], incident_id: str) -> dict:
    snaps = []
    for inst in instances:
        for bdm in inst.get("BlockDeviceMappings", []):
            vol = bdm.get("Ebs", {}).get("VolumeId")
            if not vol:
                continue
            s = ec2.create_snapshot(
                VolumeId=vol,
                Description=f"TriggerHunt forensic copy {incident_id} {inst['InstanceId']}",
                TagSpecifications=[
                    {
                        "ResourceType": "snapshot",
                        "Tags": [
                            {"Key": "Project", "Value": PROJECT},
                            {"Key": "triggerhunt:incident", "Value": incident_id},
                            {"Key": "triggerhunt:source-instance", "Value": inst["InstanceId"]},
                        ],
                    }
                ],
            )
            snaps.append({"instance": inst["InstanceId"], "volume": vol, "snapshot": s["SnapshotId"]})
    return {"snapshots": snaps}


# ------------------------------------------------------------------ entry point


def handle(event: dict, clients: dict[str, Any] | None = None) -> dict:
    clients = clients or _clients()
    t_start = time.time()
    now = datetime.now(UTC)
    source, records = extract_events(event)
    incident_id = f"inc-{now.strftime('%Y%m%dT%H%M%SZ')}-{int(t_start * 1000) % 100000:05d}"
    timeline: list[dict] = []

    def step(name: str, fn, *args) -> dict:
        t0 = time.time()
        try:
            out = fn(*args)
            ok = True
        except Exception as exc:  # noqa: BLE001 - a failed step must not stop the rest
            out, ok = {"error": repr(exc)}, False
        timeline.append(
            {"step": name, "ok": ok, "at": time.time(), "ms": round((time.time() - t0) * 1000, 1), **out}
        )
        return out

    if source == "guardduty":
        finding = records[0]
        incident = {
            "incident_id": incident_id,
            "kind": "guardduty-finding",
            "finding_type": finding.get("type"),
            "severity": finding.get("severity"),
            "received_at": now.isoformat(),
        }
    else:
        hits = [r for r in records if is_canary_use(r)]
        if not hits:
            return {"incident_id": None, "ignored": len(records)}
        first_use = min((_parse_time(r.get("eventTime")) for r in hits if r.get("eventTime")), default=None)
        source_ips = {r.get("sourceIPAddress") for r in hits if r.get("sourceIPAddress")}
        step("deactivate_key", deactivate_key, clients["iam"])
        step("revoke_sessions", revoke_sessions, clients["iam"], now)
        instances = affected_instances(clients["ec2"], source_ips)
        step("quarantine", quarantine, clients["ec2"], instances)
        step("snapshot", snapshot, clients["ec2"], instances, incident_id)
        contained_at = time.time()
        incident = {
            "incident_id": incident_id,
            "kind": "canary-credential-use",
            "trigger_path": source,
            "canary_calls": [
                {
                    k: r.get(k)
                    for k in (
                        "eventTime",
                        "eventSource",
                        "eventName",
                        "sourceIPAddress",
                        "userAgent",
                        "eventID",
                    )
                }
                for r in hits
            ],
            "first_canary_use": first_use,
            "received_at": now.isoformat(),
            "time_to_alert_s": round(t_start - first_use, 1) if first_use else None,
            "time_to_contain_s": round(contained_at - first_use, 1) if first_use else None,
        }

    incident["timeline"] = timeline
    if EVIDENCE_BUCKET:
        step("record", lambda: {"s3_key": _record(clients["s3"], incident)})
    if SNS_TOPIC_ARN:
        step("alert", lambda: {"message_id": _alert(clients["sns"], incident)})
    incident["timeline"] = timeline
    return incident


def _record(s3, incident: dict) -> str:
    key = f"incidents/{incident['incident_id']}.json"
    s3.put_object(
        Bucket=EVIDENCE_BUCKET,
        Key=key,
        Body=json.dumps(incident, indent=2, default=str).encode(),
        ContentType="application/json",
        ServerSideEncryption="aws:kms",  # the bucket policy denies uploads without this header
        ChecksumAlgorithm="SHA256",  # Object Lock buckets require an integrity checksum
    )
    return key


def _alert(sns, incident: dict) -> str:
    subject = f"[TriggerHunt] {incident['kind']} {incident['incident_id']}"[:100]
    return sns.publish(
        TopicArn=SNS_TOPIC_ARN, Subject=subject, Message=json.dumps(incident, indent=2, default=str)
    )["MessageId"]


def lambda_handler(event, context):  # AWS entry point
    result = handle(event)
    print(json.dumps(result, default=str))  # lands in the Lambda's CloudWatch log group
    return result
