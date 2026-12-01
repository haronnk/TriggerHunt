# Compliance considerations

How TriggerHunt's controls line up with the standards named in the syllabus (CS Unit V, CFIR
Unit I). This is a **mapping for discussion**, not a certification claim.

> Control numbers below are from ISO/IEC 27001:2022 Annex A, ISO/IEC 27017:2015 and NIST CSF 2.0
> as we understand them. **Verify each number against the standard text before submitting the
> report.**

## ISO/IEC 27001:2022 Annex A (selected) and ISO/IEC 27017

| Control (27001 Annex A) | Topic | TriggerHunt implementation |
|---|---|---|
| 5.15, 5.18, 8.2 | Access control, access rights, privileged access | Least-privilege IAM per component; no root use; SSO/MFA for Terraform; canary deny-all |
| 5.23 | Information security for use of cloud services | Shared-responsibility analysis (`docs/architecture.md` trust boundaries); provider-native controls on both clouds |
| 5.24–5.28 | Incident management (planning, assessment, response, learning, evidence) | Runbook (`docs/runbooks/incident-response.md`); automated playbooks; incident JSON + hash-chained evidence |
| 5.30 | ICT readiness for business continuity | AWS Backup; cross-cloud copy to GCS; restore drill with measured RTO/RPO |
| 8.5 | Secure authentication | IMDSv2; RDS IAM auth; OIDC for CI; no long-lived CI keys |
| 8.9 | Configuration management | All infrastructure as Terraform; Checkov in CI |
| 8.13 | Information backup | `infra/aws/backup.tf`; `infra/gcp/transfer.tf` |
| 8.15, 8.16 | Logging, monitoring | CloudTrail (all regions, log validation), GuardDuty, flow logs, Cloud Audit Logs, alert policies |
| 8.20, 8.22 | Network security, segregation | 3-tier VPC; isolated DB subnets; deny-by-default SGs; quarantine SG; WAF |
| 8.24 | Use of cryptography | KMS/Cloud KMS customer-managed keys with rotation; TLS-only bucket policies |
| 8.25, 8.28 | Secure development, secure coding | pytest suites; ruff; pre-commit secret scanning; code review via PRs |

ISO/IEC 27017 (cloud-specific guidance) adds, among others: shared roles and responsibilities
(CLD.6.3.1), removal of customer assets on termination (CLD.8.1.5: our teardown procedure),
segregation in virtual environments (CLD.9.5.1), administrator operational security
(CLD.12.1.5), monitoring of cloud services (CLD.12.4.5).

## NIST Cybersecurity Framework 2.0

| Function | TriggerHunt |
|---|---|
| Govern (GV) | SAFETY.md rules; budget limits; syllabus-driven scope |
| Identify (ID) | Asset inventory = Terraform state; STRIDE threat model |
| Protect (PR) | IAM, encryption, segmentation, WAF, IMDSv2 |
| Detect (DE) | Canary credentials, CloudTrail/Audit Logs, GuardDuty, TriggerHunt detector |
| Respond (RS) | Containment Lambda / Function, incident runbook |
| Recover (RC) | AWS Backup, cross-cloud copy, restore drill |

## CIS Benchmarks

Posture will be **measured**, not claimed: Prowler (AWS) and ScoutSuite (AWS + GCP) against the
CIS AWS Foundations and CIS GCP Foundations benchmarks after the first `terraform apply`. The
pass rate and each failed check (fixed or justified) go into the lab report. *Not run yet: no
accounts.*

## Data protection (GDPR, India DPDP Act 2023)

- **No personal data is processed.** The decoy app holds synthetic data only; benchmark
  payloads record fingerprints (length + SHA-256), never content.
- Data minimisation is designed in: logs keep tool definitions and results, not user content.
- Team members' identities appear only in git history and cloud audit logs of our own accounts.

## HIPAA

Out of scope: no health information is processed.

## Penetration testing policy

All testing targets only our own AWS account and GCP project, within the AWS and Google Cloud
penetration-testing policies (no DoS, no testing of provider infrastructure). Planned tool: Pacu
against our own AWS account, using a dedicated test user.

## Evidence handling and law (CFIR Unit I)

- Integrity: SHA-256 hash chain + Object Lock / retention policy; CloudTrail digest validation.
- Process references: NIST SP 800-86 (integrating forensics into IR), ISO/IEC 27037 (identification,
  collection, acquisition, preservation of digital evidence), RFC 3227 (order of volatility).
- Admissibility in India: electronic records are governed by the Bharatiya Sakshya Adhiniyam 2023
  (s. 63, formerly s. 65B Indian Evidence Act), which requires a certificate describing how the
  record was produced. Our custody log and hash chain are designed to support such a certificate.
