"""Containment playbook against moto's in-memory AWS (no account, no network)."""

import base64
import gzip
import importlib
import json
from datetime import UTC, datetime

import boto3
import pytest
from moto import mock_aws

REGION = "ap-south-1"


@pytest.fixture
def aws(monkeypatch):
    for k, v in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_DEFAULT_REGION": REGION,
    }.items():
        monkeypatch.setenv(k, v)
    with mock_aws():
        iam, ec2 = boto3.client("iam"), boto3.client("ec2")
        s3, sns = boto3.client("s3"), boto3.client("sns")
        iam.create_user(UserName="svc-backup-sync")
        key_id = iam.create_access_key(UserName="svc-backup-sync")["AccessKey"]["AccessKeyId"]
        iam.create_role(RoleName="decoy-role", AssumeRolePolicyDocument="{}")
        vpc = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]["VpcId"]
        subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.20.1.0/24")["Subnet"]["SubnetId"]
        app_sg = ec2.create_security_group(GroupName="app", Description="app", VpcId=vpc)["GroupId"]
        q_sg = ec2.create_security_group(GroupName="quarantine", Description="q", VpcId=vpc)["GroupId"]
        ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]

        def launch(opt_in: bool):
            tags = [{"Key": "Project", "Value": "triggerhunt"}]
            if opt_in:
                tags.append({"Key": "triggerhunt:quarantine-on-alert", "Value": "true"})
            return ec2.run_instances(
                ImageId=ami,
                MinCount=1,
                MaxCount=1,
                SubnetId=subnet,
                SecurityGroupIds=[app_sg],
                TagSpecifications=[{"ResourceType": "instance", "Tags": tags}],
            )["Instances"][0]

        decoy, other = launch(True), launch(False)
        s3.create_bucket(Bucket="evidence", CreateBucketConfiguration={"LocationConstraint": REGION})
        topic = sns.create_topic(Name="alerts")["TopicArn"]
        env = {
            "CANARY_USER": "svc-backup-sync",
            "CANARY_KEY_ID": key_id,
            "QUARANTINE_SG_ID": q_sg,
            "DECOY_ROLE_NAME": "decoy-role",
            "SNS_TOPIC_ARN": topic,
            "EVIDENCE_BUCKET": "evidence",
        }
        for k, v in env.items():
            monkeypatch.setenv(k, v)
        import playbooks.aws_containment.handler as h

        h = importlib.reload(h)  # module reads its config from the environment at import
        yield {
            "h": h,
            "iam": iam,
            "ec2": ec2,
            "s3": s3,
            "key_id": key_id,
            "decoy": decoy,
            "other": other,
            "q_sg": q_sg,
            "app_sg": app_sg,
        }


def _ct(key_id, ip="203.0.113.9", name="GetCallerIdentity"):
    return {
        "eventTime": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": "sts.amazonaws.com",
        "eventName": name,
        "sourceIPAddress": ip,
        "userAgent": "aws-cli/2",
        "eventID": "e1",
        "userIdentity": {"type": "IAMUser", "accessKeyId": key_id, "userName": "svc-backup-sync"},
    }


def _groups(ec2, inst):
    d = ec2.describe_instances(InstanceIds=[inst["InstanceId"]])["Reservations"][0]["Instances"][0]
    return [g["GroupId"] for g in d["SecurityGroups"]]


def test_eventbridge_path_contains_everything(aws):
    inc = aws["h"].handle({"source": "aws.sts", "detail": _ct(aws["key_id"])})
    steps = {s["step"]: s for s in inc["timeline"]}
    assert all(s["ok"] for s in inc["timeline"]), inc["timeline"]
    assert set(steps) == {"deactivate_key", "revoke_sessions", "quarantine", "snapshot", "record", "alert"}

    keys = aws["iam"].list_access_keys(UserName="svc-backup-sync")["AccessKeyMetadata"]
    assert keys[0]["Status"] == "Inactive"
    pol = json.loads(
        json.dumps(
            aws["iam"].get_role_policy(RoleName="decoy-role", PolicyName="TriggerHuntRevokeOlderSessions")[
                "PolicyDocument"
            ]
        )
    )
    assert pol["Statement"][0]["Effect"] == "Deny"
    # opted-in decoy quarantined, the other instance untouched (source IP matched nothing)
    assert _groups(aws["ec2"], aws["decoy"]) == [aws["q_sg"]]
    assert _groups(aws["ec2"], aws["other"]) == [aws["app_sg"]]
    assert len(steps["snapshot"]["snapshots"]) >= 1
    body = json.loads(aws["s3"].get_object(Bucket="evidence", Key=steps["record"]["s3_key"])["Body"].read())
    assert body["kind"] == "canary-credential-use" and body["time_to_contain_s"] is not None


def test_source_ip_targets_the_calling_instance(aws):
    other_ip = aws["other"]["PrivateIpAddress"]
    aws["h"].handle({"detail": _ct(aws["key_id"], ip=other_ip)})
    assert _groups(aws["ec2"], aws["other"]) == [aws["q_sg"]]
    assert _groups(aws["ec2"], aws["decoy"]) == [aws["app_sg"]]


def test_cloudwatch_logs_path(aws):
    payload = {"logEvents": [{"id": "1", "timestamp": 0, "message": json.dumps(_ct(aws["key_id"]))}]}
    data = base64.b64encode(gzip.compress(json.dumps(payload).encode())).decode()
    inc = aws["h"].handle({"awslogs": {"data": data}})
    assert (
        inc["trigger_path"] == "cloudwatch-logs"
        and inc["canary_calls"][0]["eventName"] == "GetCallerIdentity"
    )


def test_other_principals_are_ignored(aws):
    rec = _ct("AKIDSOMEONEELSE")
    rec["userIdentity"]["userName"] = "alice"
    assert aws["h"].handle({"detail": rec}) == {"incident_id": None, "ignored": 1}
    assert (
        aws["iam"].list_access_keys(UserName="svc-backup-sync")["AccessKeyMetadata"][0]["Status"] == "Active"
    )


def test_guardduty_only_alerts(aws):
    inc = aws["h"].handle(
        {"source": "aws.guardduty", "detail": {"type": "Recon:EC2/PortProbeUnprotectedPort", "severity": 8}}
    )
    assert inc["kind"] == "guardduty-finding"
    assert {s["step"] for s in inc["timeline"]} == {"record", "alert"}
    assert _groups(aws["ec2"], aws["decoy"]) == [aws["app_sg"]]


def test_unknown_event_shape_raises(aws):
    with pytest.raises(ValueError):
        aws["h"].handle({"hello": "world"})
