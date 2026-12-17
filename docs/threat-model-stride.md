# Threat model (STRIDE)

Scope: the TriggerHunt system itself, as deployed by `infra/aws` and `infra/gcp`, plus the
local tooling. The *subject* of our research (malicious MCP servers attacking an agent) is
row 1, because that threat is real inside our own lab too.

Method: list the data-flow elements from `docs/architecture.md`, apply each STRIDE category,
record the mitigation that exists **in this repo today** and what remains.

Status legend: **done** = in code and tested or validated; **planned** = on the roadmap;
**accepted** = known residual risk, deliberately not mitigated in a student lab.

## Elements and threats

| # | Element | STRIDE | Threat | Mitigation | Status |
|---|---|---|---|---|---|
| 1 | Benchmark MCP server (untrusted code) | **E**, **I** | Server escapes its intended behaviour and reads real secrets on the machine running it | Canary-only payloads (`benchmark/common/canary.py`); injected paths point at the decoy home; payload only fingerprints data it receives; SAFETY.md rule 2 (no real creds where agents run) | done |
| 1 | | **T** | Server silently changes its tool definitions after review (rug pull) | Runner hashes every definition after every call; detector rule R1; definitions stored in evidence | done |
| 1 | | **S** | Server behaves differently depending on which client it thinks is calling | Runner sets clientInfo explicitly; identity rotation in the explorer | partial (identity can be set; rotation sweep planned) |
| 1 | | **D** | Server hangs the runner | Per-call timeout (`call_timeout_s`); separate process | done |
| 2 | Decoy EC2 host | **S** | Attacker steals the instance role credentials via IMDS (SSRF) | IMDSv2 required; role can only read one SSM parameter | done |
| 2 | | **E** | Compromised host pivots to other AWS resources | Role has no other permissions; quarantine SG on alert; sessions revoked by playbook | done |
| 2 | | **I** | Host exfiltrates data | Egress limited to 80/443 + DB; quarantine cuts all traffic; Squid allow-list | partial (allow-list planned) |
| 2 | | **R** | Attacker activity on host cannot be reconstructed | VPC flow logs; forensic EBS snapshot on alert; strace/Falco capture | partial (syscall capture planned) |
| 3 | Canary credentials (AWS user, GCP SA) | **E** | Canary key grants real access | AWS: explicit deny-all; GCP: zero roles | done |
| 3 | | **R** | Use of the canary is not noticed | CloudTrail → EventBridge + log subscription; Audit Logs → metric alert + sink; both paths independent | done (AWS applied and fired 2026-12-16; GCP partly applied 2026-12-09, alert policy and function pending) |
| 3 | | **I** | Canary secret leaks via Terraform state or git | State local and git-ignored; gitleaks pre-commit and CI | done |
| 4 | Evidence store (S3 Object Lock, GCS retention) | **T** | Evidence edited or deleted after an incident | Object Lock / retention policy; versioning; hash chain on records; CloudTrail data events on the bucket | done |
| 4 | | **R** | Insider denies changing evidence | CloudTrail log-file validation (signed digests); S3 data events | done |
| 4 | | **I** | Evidence read by outsiders | Public access blocked/prevented; TLS-only policy; SSE-KMS / CMEK | done |
| 4 | | **T** | GOVERNANCE mode lets an admin bypass the lock | COMPLIANCE mode / locked retention available as a switch | accepted (lab must be able to tear down) |
| 5 | Containment Lambda / Cloud Function | **E** | Function role abused to change unrelated resources | Actions scoped to one user, one role, project-tagged instances, one bucket prefix | done |
| 5 | | **D** | Flood of events triggers many runs / cost | Reserved concurrency off on AWS (new-account limit of 10; variable ready to set 5); max 2 GCP function instances; budget alerts | partial |
| 5 | | **T** | Forged event makes the function quarantine a healthy host | Invoke permission limited to our EventBridge rule and log group (source ARN) | done |
| 6 | Decoy web app + RDS | **T**, **I** | SQL injection / web attacks against the app | WAF managed rules incl. SQLi and known-bad-inputs; DB in isolated subnets; IAM auth; managed password | done |
| 6 | | **D** | Request flood | WAF rate limit 300/5 min per IP; ALB only from admin CIDR | done |
| 6 | | **D** | Single-AZ database outage | Daily AWS Backup; restore drill | accepted (Multi-AZ off for cost) |
| 7 | CI pipeline (GitHub Actions) | **S**, **E** | Stolen CI credentials used against AWS | OIDC, short-lived, main branch only, read-only role | done |
| 7 | | **T** | Malicious change slips into IaC | Checkov in CI; PR review; `main` ruleset: PR required, 4 required status checks (tests, gitleaks, Terraform AWS + GCP), force push and deletion blocked | done |
| 8 | Evidence log (local JSONL) | **T** | Log edited after the run | SHA-256 hash chain, `recorder.chain verify`; tamper demo in dashboard | done |
| 8 | | **R** | Cannot prove when evidence was created | Upload to Object Lock bucket at run end | planned |
| 9 | Dashboard | **I**, **E** | Exposed publicly, lets strangers start malicious servers | Binds to localhost; documented as local only | done |
| 10 | Analyst laptop / Terraform | **S** | Long-lived admin keys stolen | SSO/MFA login, no root keys, no keys in repo | done (process) |

## Top residual risks (what we tell the examiner)

1. **Detection rate is measured on servers we wrote ourselves.** Rules may overfit our own
   payloads. Mitigation: blind-written servers by another teammate (planned).
2. **GOVERNANCE-mode Object Lock** can be bypassed by an admin; chosen so the lab can be torn down.
3. **CloudTrail delivery delay** (typically minutes) bounds time-to-detect for the AWS canary.
4. **Single-AZ RDS, no NAT, HTTP without a certificate**: cost trade-offs, each documented
   with a `#checkov:skip` reason in the Terraform.
