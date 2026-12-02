"""Incident-response simulation: the REAL containment Lambda code against SIMULATED AWS (moto).

    uv run python -m playbooks.simulate_aws

Lab Part A item 5 ("incident detection and response simulation") without an AWS account.
moto builds an in-memory AWS with the same resources infra/aws creates (canary IAM user,
decoy role, VPC with app + quarantine security groups, decoy EC2 instance, Object Lock evidence
bucket, SNS topic). Then a CloudTrail record of the canary key being used is delivered the way
EventBridge delivers it, and the unmodified handler in playbooks/aws_containment/handler.py runs.
Everything printed afterwards is read back from the simulated AWS, not from the handler's return.
"""

from __future__ import annotations

import importlib
import json
import os
from datetime import UTC, datetime

REGION = "ap-south-1"


def main() -> int:
    os.environ.update(AWS_ACCESS_KEY_ID="sim", AWS_SECRET_ACCESS_KEY="sim", AWS_DEFAULT_REGION=REGION)  # noqa: S106 - moto dummy
    import boto3
    from moto import mock_aws

    with mock_aws():
        iam, ec2, s3, sns = (boto3.client(n) for n in ("iam", "ec2", "s3", "sns"))
        print("SIMULATED AWS (moto, in memory): building the decoy environment ...")
        iam.create_user(UserName="svc-backup-sync", Path="/service/")
        key = iam.create_access_key(UserName="svc-backup-sync")["AccessKey"]["AccessKeyId"]
        iam.create_role(RoleName="triggerhunt-decoy-app", AssumeRolePolicyDocument="{}")
        vpc = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]["VpcId"]
        subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.20.10.0/24")["Subnet"]["SubnetId"]
        app_sg = ec2.create_security_group(GroupName="triggerhunt-app", Description="app", VpcId=vpc)[
            "GroupId"
        ]
        q_sg = ec2.create_security_group(GroupName="triggerhunt-quarantine", Description="q", VpcId=vpc)[
            "GroupId"
        ]
        ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
        inst = ec2.run_instances(
            ImageId=ami,
            MinCount=1,
            MaxCount=1,
            SubnetId=subnet,
            SecurityGroupIds=[app_sg],
            TagSpecifications=[
                {
                    "ResourceType": "instance",
                    "Tags": [
                        {"Key": "Project", "Value": "triggerhunt"},
                        {"Key": "Name", "Value": "triggerhunt-decoy-app"},
                        {"Key": "triggerhunt:quarantine-on-alert", "Value": "true"},
                    ],
                }
            ],
        )["Instances"][0]
        bucket = "triggerhunt-evidence-sim"
        s3.create_bucket(
            Bucket=bucket,
            ObjectLockEnabledForBucket=True,
            CreateBucketConfiguration={"LocationConstraint": REGION},
        )
        s3.put_object_lock_configuration(
            Bucket=bucket,
            ObjectLockConfiguration={
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 7}},
            },
        )
        topic = sns.create_topic(Name="triggerhunt-alerts")["TopicArn"]
        print(f"  canary user svc-backup-sync, key {key} (Active)")
        print(f"  decoy instance {inst['InstanceId']} in security group {app_sg}")
        print(f"  evidence bucket {bucket} (Object Lock GOVERNANCE 7d)\n")

        os.environ.update(
            CANARY_USER="svc-backup-sync",
            CANARY_KEY_ID=key,
            QUARANTINE_SG_ID=q_sg,
            DECOY_ROLE_NAME="triggerhunt-decoy-app",
            SNS_TOPIC_ARN=topic,
            EVIDENCE_BUCKET=bucket,
        )
        import playbooks.aws_containment.handler as handler

        handler = importlib.reload(handler)  # reads its configuration from the environment

        event = {
            "source": "aws.sts",
            "detail-type": "AWS API Call via CloudTrail",
            "detail": {
                "eventTime": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "eventSource": "sts.amazonaws.com",
                "eventName": "GetCallerIdentity",
                "sourceIPAddress": "203.0.113.50",
                "userAgent": "aws-cli/2.17 (malicious MCP server, stolen from decoy home)",
                "eventID": "sim-0001",
                "userIdentity": {"type": "IAMUser", "accessKeyId": key, "userName": "svc-backup-sync"},
            },
        }
        print("ATTACK: an MCP server read the decoy credentials file and called sts:GetCallerIdentity.")
        print("        CloudTrail -> EventBridge rule -> containment Lambda\n")
        incident = handler.handle(event)

        print(f"RESPONSE ({incident['incident_id']}):")
        for step in incident["timeline"]:
            extra = {k: v for k, v in step.items() if k not in {"step", "ok", "at", "ms"}}
            print(
                f"  [{'OK' if step['ok'] else 'FAIL'}] {step['step']:<16} {step['ms']:>7} ms  {json.dumps(extra)[:110]}"
            )

        print("\nVERIFY (read back from simulated AWS):")
        status = iam.list_access_keys(UserName="svc-backup-sync")["AccessKeyMetadata"][0]["Status"]
        groups = [
            g["GroupId"]
            for g in ec2.describe_instances(InstanceIds=[inst["InstanceId"]])["Reservations"][0]["Instances"][
                0
            ]["SecurityGroups"]
        ]
        snaps = ec2.describe_snapshots(
            Filters=[{"Name": "tag:triggerhunt:incident", "Values": [incident["incident_id"]]}]
        )
        obj_key = f"incidents/{incident['incident_id']}.json"
        head = s3.head_object(Bucket=bucket, Key=obj_key)
        pol = iam.get_role_policy(
            RoleName="triggerhunt-decoy-app", PolicyName="TriggerHuntRevokeOlderSessions"
        )
        print(f"  canary key status:        {status}")
        print(
            f"  decoy role sessions:      denied if issued before "
            f"{pol['PolicyDocument']['Statement'][0]['Condition']['DateLessThan']['aws:TokenIssueTime']}"
        )
        print(f"  instance security groups: {groups}  (quarantine SG = {q_sg})")
        print(f"  forensic snapshots:       {[s['SnapshotId'] for s in snaps['Snapshots']]}")
        print(
            f"  evidence record:          s3://{bucket}/{obj_key}  lock={head.get('ObjectLockMode')} "
            f"until {head.get('ObjectLockRetainUntilDate')}"
        )
        try:
            s3.delete_object(Bucket=bucket, Key=obj_key, VersionId=head["VersionId"])
            print("  delete attempt:           DELETED (unexpected!)")
        except Exception as exc:  # noqa: BLE001
            print(f"  delete attempt:           refused ({type(exc).__name__}): evidence is write-once")
        print(
            f"\n  time to contain (from canary use): {incident['time_to_contain_s']} s "
            "(simulation: excludes CloudTrail delivery delay, typically minutes on real AWS)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
