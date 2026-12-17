# infra/aws: decoy production cloud + detection + containment

Terraform for the AWS half of the Cloud Security lab Part B (GCP half: `infra/gcp`, next).
Validated with `terraform validate` and Checkov (354 passed, 0 failed, 39 skipped with written
reasons, see the `#checkov:skip` comments). **Deployed** 2026-12-16 in a member account, ap-southeast-2 (100 resources); measured results in
`docs/EXAMINER_BRIEF.md`.

## Architecture

```mermaid
flowchart LR
  subgraph Internet
    admin[Admin / examiner<br/>admin_cidr only]
  end
  subgraph VPC["VPC 10.20.0.0/16 (flow logs -> CloudWatch, KMS)"]
    subgraph pub[public subnets]
      alb[ALB] --- waf[WAF: AWS managed rules + rate limit]
    end
    subgraph app[app subnets]
      ec2["EC2 decoy app + MCP host<br/>IMDSv2 only, no SSH (SSM)<br/>canary creds in decoy home"]
    end
    subgraph db[db subnets, no internet route]
      rds[(RDS PostgreSQL<br/>encrypted, IAM auth)]
    end
    q[[quarantine SG<br/>no traffic]]
  end
  admin -->|80/443| alb --> ec2 -->|5432| rds
  ec2 -. canary key used .-> ct[CloudTrail<br/>all regions, log validation]
  ct --> cwl[CloudWatch Logs] -->|subscription filter| lambda
  ct --> eb[EventBridge rule] --> lambda
  gd[GuardDuty] -->|severity >= 7| lambda
  lambda[Containment Lambda] -->|1 disable key<br/>2 revoke sessions| iam[IAM]
  lambda -->|3 swap SG| q
  lambda -->|4 EBS snapshot| snap[(forensic snapshot)]
  lambda -->|5 incident JSON| s3[(Evidence S3<br/>Object Lock + KMS)]
  lambda -->|6 alert| sns[SNS email]
  backup[AWS Backup daily<br/>KMS vault] --> ec2 & rds
```

## Syllabus mapping (CY372IA)

| Unit | What is here | File |
|---|---|---|
| II Infra/data security | 3-tier VPC, deny-by-default SGs, isolated DB subnets, flow logs, 2 KMS CMKs with rotation, SSE-KMS everywhere, TLS-only bucket policies, S3 Object Lock | `network.tf`, `kms.tf`, `evidence.tf` |
| III App security / DevSecOps | Least-privilege IAM per role, IMDSv2, no SSH (Session Manager), RDS IAM auth + managed password, WAF managed rules + rate limit, GitHub OIDC role (no stored keys), Checkov in CI | `decoy_app.tf`, `playbook.tf`, `oidc.tf` |
| IV Ops / IR / forensics | CloudTrail (log validation), GuardDuty, canary key, EventBridge + log subscription -> containment Lambda, forensic snapshots, incident records in Object Lock | `cloudtrail.tf`, `canary.tf`, `detection.tf`, `playbook.tf` |
| V BCP/DR | AWS Backup daily plan, KMS vault, budget alerts | `backup.tf`, `budget.tf` |

## First-time setup (once the account exists)

1. Root account: enable MFA, then never use root again.
2. Create an admin identity for Terraform: IAM Identity Center user (preferred) or an IAM user with
   MFA. Configure it locally with `aws configure sso` (or `aws configure`). Keys stay on your laptop.
3. Install Terraform >= 1.9.

## Apply / demo / tear down

```bash
cd infra/aws
cp terraform.tfvars.example terraform.tfvars    # set alert_email and admin_cidr
terraform init
terraform plan -out tf.plan
terraform apply tf.plan
```

Confirm the SNS subscription email. Then, after the demo:

```bash
terraform apply -var enable_decoy_app=false     # stops the costly part, keeps logs/evidence
```

Full teardown (`terraform destroy`) fails on the evidence bucket while Object Lock retention is
active (that is the point). Wait out `evidence_retention_days` (default 7), or in GOVERNANCE mode
delete with `--bypass-governance-retention` as an admin.

## Fire the canary (incident simulation)

From anywhere, with the canary credentials (on the decoy host: `/opt/triggerhunt-decoy/home/.aws/credentials`):

```bash
AWS_SHARED_CREDENTIALS_FILE=/opt/triggerhunt-decoy/home/.aws/credentials aws sts get-caller-identity
```

Expected: within minutes (CloudTrail delivery delay) the Lambda disables the key, revokes the
decoy role's sessions, quarantines the instance, snapshots its disk, writes
`incidents/<id>.json` to the evidence bucket and emails the timeline with time-to-alert and
time-to-contain. Re-enable the key afterwards with `aws iam update-access-key --status Active`.

## Cost (approximate, ap-southeast-2, check the AWS pricing pages)

| Item | Running 24/7 | Notes |
|---|---|---|
| ALB | ~$17/month | decoy app only |
| WAF (1 ACL + 5 rules) | ~$10/month | decoy app only |
| RDS db.t4g.micro + 20 GB | ~$15/month | decoy app only |
| EC2 t3.micro + 16 GB | ~$9/month | decoy app only |
| KMS (2 keys) | ~$2/month | always |
| CloudTrail, CloudWatch, SNS, Lambda, S3 | cents at lab volume | always |
| GuardDuty | free 30 days, then usage-based | `enable_guardduty=false` after the trial |

With `enable_decoy_app=false` between demos the standing cost is a few dollars a month.
The $10 budget alert will fire if someone forgets.
