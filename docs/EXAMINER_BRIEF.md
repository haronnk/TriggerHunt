# Cloud Security lab exam: team brief (CY372IA, Part B)

Read this the night before. It says what we built, what we planned but did not build, who
presents what, and how to answer the examiner. All numbers here were measured on our real AWS
account on 2026-12-16.

## 1. The 30-second pitch (anyone can say this)

> "AI agents now hold cloud credentials and use third-party tool servers (MCP servers). A
> malicious server can behave well during review and turn bad later: on a date, after N calls,
> or only when it runs in the cloud. Our project detects those servers, and in case one slips
> through, our cloud is built to catch and contain stolen credentials automatically.
> For this lab we built a small production-style system on AWS (a website, a database and
> backups), secured it in layers, planted a decoy key, and showed that using the key is
> detected and contained in about 8 seconds."

## 2. Lab Part B checklist: what we show for each line

| Part B requirement | What we built | Where to show it | Status |
|---|---|---|---|
| Cloud platform (one is enough: confirmed with the course teacher 2026-12-17) | AWS, one account in ap-southeast-2 | AWS console | live |
| *Bonus:* second cloud | GCP project `triggerhunt-517217` (asia-south1) | GCP console; `infra/gcp/` + green CI | **bonus, partly applied**: first `terraform apply` on 2026-12-09 created 30 of 39 resources (KMS key, backup + log buckets, canary SA + key, audit logs, log metric, sink); the alert policy, containment function and budget need a second `terraform apply` |
| Website + database + backup | Decoy "Acme Billing Portal" on EC2 behind an ALB; Postgres on RDS; AWS Backup daily plan | Browser, RDS, AWS Backup | live |
| IAM | Least-privilege roles; canary user with explicit deny-all; GitHub OIDC read-only role (no stored keys); IMDSv2 required | IAM console | live |
| Network segmentation | One VPC with three tiers: public (ALB only), app (private), DB (private); security groups chained ALB → app → DB; admin IP allow-list; quarantine SG with no rules; VPC Flow Logs | VPC console | live |
| Encryption | Two customer-managed KMS keys (logs, data); RDS, EBS, S3, SSM, backup vault encrypted; bucket policy denies unencrypted uploads and non-TLS access | KMS, S3 → Properties | live (HTTP to the website, no HTTPS: no domain) |
| Monitoring | CloudTrail (log-file validation on), GuardDuty, CloudWatch Logs, WAF (managed rules + rate limit), SNS email alerts, Budget alert | Each console | live |
| Incident detection | Canary key use → CloudTrail → EventBridge **and** CloudWatch Logs (two independent paths) → Lambda | Live canary fire | live, measured |
| Incident response / recovery | Lambda: disable key, revoke sessions, quarantine instance, EBS snapshot, write incident record to S3 Object Lock, email alert. Recovery = `terraform apply` back to known-good state | Lambda logs, IAM, EC2, S3, email | live, measured |
| Recovery drill | RDS point-in-time restore to a new instance (private, encrypted) | RDS → Databases: `triggerhunt-restore-test` next to the original; `docs/runbooks/restore-drill.md` | **done: RTO 10 min 43 s, RPO 5 min 23 s** |
| Architecture diagram | Mermaid diagram: AWS system + GCP bonus | `docs/architecture.md` | done |
| STRIDE threat model | 10 elements, each threat with mitigation and status | `docs/threat-model-stride.md` | done |
| Security tools used | Terraform, Checkov (IaC scan), gitleaks + GitGuardian (secrets), GitHub Actions CI with required checks, CloudTrail, GuardDuty, WAF, KMS, AWS Backup | GitHub → Actions | done |
| Compliance | ISO/IEC 27001:2022 + 27017, NIST CSF 2.0, CIS, GDPR / India DPDP, HIPAA (out of scope), pen-test policy | `docs/compliance.md` | done |

### Measured results (real AWS, ap-southeast-2)

| Path | Time to alert | Time to contain |
|---|---|---|
| EventBridge (run 1) | **5.8 s** | **8.3 s** |
| CloudWatch Logs subscription (run 2) | 53.8 s | 56.1 s |

Two paths on purpose: if one fails, the other still fires. 100 AWS resources, all from Terraform.

## 3. Original plan vs what we did

Be honest about this list. The examiner will respect "planned, not done, here is why" far more
than a claim that falls apart under one question.

| Planned | Outcome | What to say |
|---|---|---|
| AWS + GCP both deployed | AWS deployed (the Part B requirement: one cloud). GCP kept as a bonus, partly applied (30 of 39 resources on 2026-12-09) | "Part B needs one cloud, and AWS is complete and measured. We extended to GCP as a bonus: the first apply built the keys, buckets and canary; the rest needs one more apply. The code passes the same CI checks." |
| Mumbai region (ap-south-1) | Deployed in Sydney (ap-southeast-2) | "Our AWS Organization's SCP blocks EC2 in Mumbai, so we moved region. That is the SCP doing its job." |
| Separate VPCs for sandbox, prod and evidence | One VPC with three tiers; evidence in a separate locked bucket; the sandbox runs off-cloud | "Tiers + security groups give the same isolation at lower cost. Untrusted servers never run in the cloud account." |
| Lambda reserved concurrency 5 | Turned off | "New AWS accounts only allow 10 concurrent Lambdas, and AWS requires 10 to stay unreserved. It is a variable, ready to set." |
| Cross-cloud backup copy AWS → GCS (bonus) | Not applied | "Written in Terraform with keyless federation; not applied." |
| Restore drill with measured RTO/RPO | Database drill done: RTO 10 min 43 s, RPO 5 min 23 s. EC2 volume restore and app re-pointing not done | "We restored the database from backup into the same private subnets: about 11 minutes, losing at most about 5 minutes of data." |
| Prowler / ScoutSuite CIS scan, Pacu pen test, Wazuh SIEM | Not done | "We used Checkov in CI for configuration checks instead. Prowler and Pacu are next." |
| HTTPS on the website | HTTP only | "No domain name, so no ACM certificate. The ALB is restricted to one admin IP." |
| Multi-AZ database | Single-AZ | "Cost. One flag in Terraform turns it on." |

Bugs we found in our own deployment and fixed (good viva material):
1. The Lambda's evidence write was **denied by our own bucket policy** because it did not send the
   KMS encryption header. Our policy caught our own mistake; we fixed the code and re-ran.
2. Object Lock buckets require an integrity checksum on uploads; we added SHA-256.
3. The reserved-concurrency limit above.

## 4. Who presents what (suggested; about 15 minutes)

| Time | Presenter | Part |
|---|---|---|
| 0–2 min | Haron | Pitch + architecture diagram |
| 2–5 min | Mohith | Website + DB, network segmentation, IAM |
| 5–8 min | Anish | Encryption, monitoring (CloudTrail, GuardDuty, WAF, CloudWatch), backup |
| 8–12 min | Haron | **Live canary fire** → key Inactive, quarantine, snapshot, evidence locked, email |
| 12–15 min | Mihir | STRIDE, tools/CI, compliance, plan vs done |

Everyone must be able to answer questions on every part, not only their own.

## 5. Questions the examiner is likely to ask

**Why a canary key?** It has zero permissions, so any use of it is an attacker by definition. That
gives a detection with no false positives, and it is cheap.

**How do you know it was contained?** We read it back: the key status is Inactive, the instance's
security group is the quarantine group, a snapshot exists, and the incident JSON is in S3.

**Can an admin delete the evidence?** Object Lock in GOVERNANCE mode: a normal delete is refused.
A privileged admin could bypass it; COMPLIANCE mode stops that, but then we could not tear the lab
down. That trade-off is in the STRIDE table.

**Where are your access keys?** There are none. We deployed from AWS CloudShell, which uses the
console session. CI uses GitHub OIDC with a read-only role. gitleaks blocks keys in commits.

**What is shared responsibility here?** AWS secures the hardware and managed services; we own IAM,
network rules, encryption settings, logging and response. Everything we showed is our side.

**What happens if EventBridge is down?** The CloudWatch Logs subscription path fires too (about
54 s instead of 6 s).

**Did you test recovery?** Yes, for the database: point-in-time restore to a new instance, ready in 10 min 43 s, with 5 min 23 s of data at risk. Both inside our targets (30 min, 24 h). Not yet done: restoring the EC2 disk and switching the app to the restored DB.

**Why not Multi-AZ / HTTPS / full GCP?** Cost, no domain, and a late GCP billing account. GCP is a bonus beyond Part B (one cloud is required) and is partly applied. All are
one Terraform change away. Say it plainly.

**How does this relate to MCP servers?** A rug-pull MCP server running inside an agent can read
credentials on the machine. Our detector (sandbox) tries to catch it before use; the cloud
controls catch it if it gets through. Detection in the sandbox, response in the cloud.

**Cost?** About $1.50–2 per day with the decoy app running; budget alert set; torn down after the exam.

## 6. Morning checklist

1. AWS CloudShell, reset to known-good state:
   `cd ~/TriggerHunt/infra/aws && TF_DATA_DIR=/tmp/tfdata terraform init -input=false && TF_DATA_DIR=/tmp/tfdata terraform apply -var region=ap-southeast-2 -auto-approve`
2. Check the key is **Active** and the instance is in the **triggerhunt-app** group.
3. Open console tabs (all ap-southeast-2): website, VPC, IAM, KMS, S3, AWS Backup, CloudTrail,
   GuardDuty, WAF, CloudWatch, Lambda, email, GitHub `docs/architecture.md`.
4. Canary fire commands: `docs/DEMO.md` (cloud section). Never show or paste the secret.
5. After the exam, delete the drill copy: `aws rds delete-db-instance --region ap-southeast-2 --db-instance-identifier triggerhunt-restore-test --skip-final-snapshot --delete-automated-backups`, then `terraform apply -var region=ap-southeast-2 -var enable_decoy_app=false -auto-approve`.
