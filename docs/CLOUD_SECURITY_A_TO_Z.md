# TriggerHunt and Cloud Security: A to Z

For the team. Read this once and you can explain every cloud part of the project, why it is
there, and which part of the syllabus it covers. All numbers are real measurements from our AWS
account. Short versions: `EXAMINER_BRIEF.md` (exam day), `AWS_CONSOLE_TOUR.md` (click-by-click),
`AWS_PLAIN_ENGLISH.md` (no jargon).

---

## 1. The problem in one paragraph

AI agents (Claude Code, Cursor, Copilot) use **MCP servers** as tools, and those agents often run
on machines that hold **cloud credentials**. A malicious MCP server can behave well during review
and turn bad later: after N calls, on a date, only when it sees it is running in the cloud, or only
for a particular client. This is a **trigger-gated or "rug-pull" server**. Today's scanners read the
tool list once and miss it (0 of 12 in our tests). Once it turns, its goal is usually to **steal
cloud keys**. So the project has two halves:

| Half | Question it answers | Where it runs |
|---|---|---|
| **Detection** (explorer + detector) | "Is this MCP server trigger-gated?" (11 of 12 caught, 0 false alarms) | Off-cloud sandbox: laptop / Codespace |
| **Cloud defence** (this document) | "If a bad server gets through and steals a key, what happens?" | **AWS** (live), GCP (bonus) |

**Detection in the sandbox, response in the cloud.**

## 2. Why the sandbox is NOT in the cloud

The sandbox deliberately runs code we treat as malicious. Our safety rule is: no real credentials
wherever untrusted servers run. Putting it in the AWS account it might attack would break that
rule. So the cloud side is the **production system being protected**, not the lab bench.
Could it move to the cloud? Yes: an EC2 instance in its own VPC with no IAM role and no egress. We
chose not to, because it adds risk and nothing the syllabus asks for.

## 3. What we deployed (AWS, live)

- Account: member account `747462816873` in an AWS Organization. Region **ap-southeast-2 (Sydney)**.
- Deployed 2026-12-16 from **AWS CloudShell**: no access keys created, none on any laptop.
- **About 100 resources**, all from Terraform (`infra/aws/`). Nothing was clicked together.
- One cloud is enough for Part B (teacher confirmed 2026-12-17). GCP is a bonus: 30 of 39
  resources applied to project `triggerhunt-517217`; alert policy, function and budget still pending.

### Architecture

```
Internet (admin IP only)
   │
   ▼
[WAF] → [ALB, public subnets]          ← only public thing
            │  (SG: alb → app)
            ▼
        [EC2 web app, app subnets]      IMDSv2, role can read 1 SSM parameter
            │  (SG: app → db, port 5432)
            ▼
        [RDS Postgres, db subnets]      no internet route, encrypted, backed up

Canary key (svc-backup-sync, deny-all) hidden in SSM /prod/backup/aws-credentials
   │ attacker uses it
   ▼
CloudTrail ──► EventBridge rule ─────────────┐   (path 1, ~6 s)
     └─────► CloudWatch Logs subscription ───┤   (path 2, ~54 s, backup)
GuardDuty finding ──► EventBridge ───────────┤
                                             ▼
                          Lambda "triggerhunt-containment"
         disable key · revoke sessions · quarantine EC2 · EBS snapshot
         · write incident JSON to S3 Object Lock · SNS email
```

Full diagram: `docs/architecture.md`.

## 4. Every cloud component: what it is, why, syllabus unit

CS = Cloud Security CY372IA, units I–V. "Part B" = lab mini project.

### 4.1 Infrastructure: website + database + backup (Part B "basic infrastructure")
| Component | Config | Why | Unit |
|---|---|---|---|
| ALB `triggerhunt-decoy` | Internet-facing, 2 AZs, only admin IP allowed | Single public entry point | CS II |
| EC2 t3.micro (decoy "Acme Billing Portal") | Private app subnet, **IMDSv2 required**, encrypted disk | The "production" target; IMDSv2 stops SSRF credential theft | CS II, III |
| RDS Postgres db.t4g.micro `triggerhunt-decoy-db` | Private db subnet, not public, KMS-encrypted, managed password, automated backups | The data store | CS II |
| AWS Backup vault + daily plan | KMS-encrypted vault, 7-day retention, tag `Backup=daily` | Disaster recovery | CS V |

### 4.2 Network segmentation (Part B "multi-layer: network")
| Component | Config | Why |
|---|---|---|
| VPC `10.20.0.0/16` | 3 tiers × 2 AZs: public (ALB), app (EC2), db (RDS) | Defence in depth |
| DB route table | Only `local` route, no internet gateway | DB cannot send data out |
| Security groups | `alb` (admin IP) → `app` (from alb) → `db` (5432 from app) → `quarantine` (no rules) | Each tier trusts only the one in front; quarantine = full isolation |
| Default SG | Emptied | No accidental open rules |
| VPC Flow Logs | All traffic → CloudWatch | Network forensics |
Units: CS II (VPC security), CS IV (logging).

### 4.3 IAM (Part B "multi-layer: IAM")
| Identity | Permissions | Why |
|---|---|---|
| `svc-backup-sync` (canary user) | Explicit **deny-all** | Looks real; any use = attacker. Zero false positives |
| `triggerhunt-decoy-app` (EC2 role) | Read one SSM parameter only | Least privilege |
| `triggerhunt-containment` (Lambda role) | Scoped to one user, tagged instances, one bucket prefix | Responder cannot be abused for anything else |
| `triggerhunt-github-ci-readonly` | GitHub **OIDC**, main branch only, read-only | No stored keys in CI |
| Organization **SCP** | Blocks EC2 in some regions (why we are in Sydney, not Mumbai) | Governance guardrail above the account |
Units: CS III (IAM across clouds, secure CI/CD), CS I (shared responsibility).

### 4.4 Encryption (Part B "multi-layer: encryption")
| What | How |
|---|---|
| Keys | Two customer-managed KMS keys (`triggerhunt-data`, `triggerhunt-logs`), rotation on |
| At rest | RDS, EBS, S3, SSM SecureString, backup vault, CloudWatch logs: all KMS |
| In transit | Bucket policies deny non-TLS. Website is HTTP only (no domain for a certificate): **known gap** |
| Enforcement | Evidence bucket policy **denies any upload without KMS encryption** (this caught our own Lambda bug) |
Unit: CS II (storage security, key management).

### 4.5 Monitoring (Part B "multi-layer: monitoring")
| Service | Role |
|---|---|
| CloudTrail | Every API call; **log-file validation** (signed digests); KMS-encrypted; to S3 + CloudWatch |
| GuardDuty | Managed threat detection; findings also trigger the Lambda |
| WAF | AWS managed rules (SQL injection, known bad inputs) + rate limit 300/5 min/IP; logs to CloudWatch |
| CloudWatch Logs | Trail, flow logs, WAF, Lambda all in one place |
| SNS `triggerhunt-alerts` | Email alert |
| AWS Budgets | $10/month alert |
Unit: CS IV (logging, monitoring, threat detection).

### 4.6 Incident detection and response (Part B "incident detection")
The **canary key** is the tripwire. Two independent detection paths fire the same Lambda:

| Path | Measured on real AWS |
|---|---|
| CloudTrail → EventBridge | **alert 5.8 s, contained 8.3 s** |
| CloudTrail → CloudWatch Logs subscription (backup) | alert 53.8 s, contained 56.1 s |

Lambda steps (NIST SP 800-61 containment): `deactivate_key` → `revoke_sessions` (deny tokens issued
before now) → `quarantine` (swap EC2 to the no-rules SG) → `snapshot` (EBS, for forensics) →
`record` (incident JSON to S3 Object Lock, SHA-256 checksum) → `alert` (SNS).
Units: CS IV (IR automation / SOAR, cloud forensics). Also CFIR III.

### 4.7 Evidence store
S3 bucket with **Object Lock (Governance, 7 days)**, versioning, SSE-KMS, public access blocked,
TLS-only. Evidence cannot be changed or deleted. Governance mode lets a privileged admin bypass it
(so we can tear the lab down); Compliance mode would not. Trade-off recorded in STRIDE.

### 4.8 Recovery drill (Part B "simulate a recovery plan")
RDS point-in-time restore to a new instance, same private subnets, 2026-12-16:

| | Result | Target |
|---|---|---|
| Recovery time (requested 20:30:47 → available 20:41:30) | **10 min 43 s** | ≤ 30 min |
| Data at risk (restore point 20:25:24) | **5 min 23 s** | ≤ 24 h |
| Restored copy | encrypted, not public | |

Not yet done: restoring the EC2 disk, switching the app to the restored DB. Second form of
recovery: `terraform apply` returns every resource to the known-good state (used after each canary run).
Unit: CS V (BCP/DR). Runbook: `docs/runbooks/restore-drill.md`.

### 4.9 DevSecOps pipeline
GitHub Actions on every PR: pytest, **Checkov** (IaC misconfigurations) on AWS and GCP Terraform,
**gitleaks** + GitGuardian (secrets), `terraform fmt/validate`. `main` is protected: PR required,
4 required checks, no force-push. Unit: CS III (secure CI/CD).

## 5. Part B checklist

| Requirement | Status |
|---|---|
| Cloud platform(s) | AWS live; GCP bonus partly applied |
| Website + DB + backup | live |
| IAM, segmentation, encryption, monitoring | live |
| Incident detection | live, measured 5.8 s / 8.3 s |
| Recovery plan simulated | done: 10 min 43 s / 5 min 23 s |
| Architecture diagram | `docs/architecture.md` |
| STRIDE threat model | `docs/threat-model-stride.md` |
| Security tools used | section 4.9 + AWS services above |
| Compliance considerations | `docs/compliance.md` (ISO 27001/27017, NIST CSF 2.0, CIS, GDPR/DPDP, HIPAA out of scope) |

## 6. Mapping to every unit of CY372IA

| Unit | Topic | Our evidence |
|---|---|---|
| I | Cloud concepts, shared responsibility, threat landscape | IaaS (EC2) + PaaS (RDS, Lambda); we own IAM, network, encryption, logging, response; AI-agent credential theft as a new threat |
| II | Platform/infra/data security, VPC, encryption, KMS | 3-tier VPC, SGs, no-egress DB tier, KMS CMKs, Object Lock |
| III | App security, DevSecOps, IAM, WAF | Least-privilege roles, OIDC CI, Checkov/gitleaks, WAF, IMDSv2 |
| IV | Operations, monitoring, IR automation, cloud forensics | CloudTrail, GuardDuty, Flow Logs, EventBridge→Lambda containment, EBS snapshot, locked evidence |
| V | GRC, compliance, BCP/DR, pen-testing | Compliance mapping, SCP guardrail, budget, backup + measured restore drill; pen-testing only our own stack |

## 7. STRIDE in one table (full version in `threat-model-stride.md`)

| Threat | Example here | Mitigation |
|---|---|---|
| Spoofing | Stolen instance credentials via SSRF | IMDSv2, role scoped to one parameter |
| Tampering | Evidence edited after incident | Object Lock, versioning, hash chain |
| Repudiation | "I didn't touch that" | CloudTrail with log-file validation |
| Information disclosure | DB data exfiltrated | DB tier has no internet route; KMS |
| Denial of service | Request flood | WAF rate limit; admin-only ALB |
| Elevation of privilege | Canary key used to do damage | Deny-all policy; quarantine; session revoke |

## 8. Bugs real AWS found (good viva material)

1. Our **own bucket policy blocked our Lambda**: it uploaded without the KMS header. Fixed in
   `playbooks/aws_containment/handler.py`.
2. **Object Lock buckets require an integrity checksum**: added SHA-256.
3. New accounts allow only **10 concurrent Lambdas**, so reserved concurrency 5 was refused. Now a
   variable, default off.
4. The organization **SCP blocked Mumbai**, so we moved to Sydney.

The simulated AWS (moto) used in tests hid all four. That is why the live deployment matters.

## 9. Known gaps (say them before the examiner does)

- Website is HTTP, not HTTPS (no domain for an ACM certificate).
- RDS single-AZ (cost; one flag turns on Multi-AZ).
- Restore drill covered the database only.
- Not done: Prowler/ScoutSuite CIS scan, Pacu pen test, Wazuh SIEM, cross-cloud backup copy.
- Lambda reserved concurrency off (account limit).
- Object Lock in Governance, not Compliance mode (deliberate, to allow teardown).

## 10. Cost

About **$2/day** with the decoy app running (ALB, RDS, WAF, EC2, public IPs). Paid from **$120 of
AWS credits** in the management account. After the exam:
`terraform apply -var region=ap-southeast-2 -var enable_decoy_app=false -auto-approve` (about
$3/month), and delete `triggerhunt-restore-test`.

## 11. Glossary

| Term | Meaning |
|---|---|
| MCP server | A tool an AI agent can call |
| Rug pull / trigger-gated | Behaves well, then turns malicious on a condition |
| Canary key | A fake credential whose only purpose is to raise an alarm when used |
| SCP | Organization-level rule that limits what any account can do |
| IMDSv2 | Token-protected EC2 metadata endpoint; stops SSRF key theft |
| Object Lock | S3 feature that makes objects undeletable for a period |
| OIDC (CI) | GitHub proves its identity to AWS and gets a short-lived token instead of a stored key |
| RTO / RPO | How long recovery takes / how much data you can lose |
| SOAR | Automated response to security events (our Lambda) |
