# TriggerHunt architecture

One page for the lab examiner: what runs where, how data and alerts flow, and which security
layer each part provides. Details: `infra/aws/README.md`, `infra/gcp/README.md`.

**Scope.** Lab Part B needs one cloud (confirmed with the course teacher 2026-12-17): **AWS** is the
required, deployed system. **GCP is a bonus** second cloud: the first `terraform apply`
(2026-12-09) created 30 of 39 resources; the alert policy, containment function and budget are
pending a second apply, and the nightly cross-cloud copy is written but not applied.

## System overview

```mermaid
flowchart TB
  subgraph Local["Analyst workstation / CI (no cloud keys)"]
    bench[Benchmark MCP servers<br/>malicious + clean, canary-only payloads]
    runner[Trigger explorer / runner<br/>call sweeps, fake clock, fake IMDS, client identity]
    det[Detector<br/>8 rules -> verdict]
    dash[Dashboard<br/>before/after demo]
    chain[(Hash-chained evidence log<br/>SHA-256 JSONL)]
    bench <-->|MCP over stdio| runner --> chain --> det --> dash
  end

  subgraph AWS["AWS account (ap-southeast-2, deployed)"]
    direction TB
    subgraph VPC["Decoy prod VPC: public / app / db tiers"]
      alb[ALB + WAF] --> host[EC2 decoy app + MCP host<br/>IMDSv2, canary creds in decoy home]
      host --> rds[(RDS PostgreSQL)]
    end
    ct[CloudTrail + GuardDuty] --> eb[EventBridge / log subscription]
    eb --> lam[Containment Lambda]
    lam -->|disable key, revoke sessions,<br/>quarantine SG, snapshot| host
    lam --> ev[(S3 evidence<br/>Object Lock + KMS)]
    lam --> sns[SNS email]
    bk[AWS Backup] --> host & rds
  end

  subgraph GCP["Bonus: GCP project (asia-south1), partly applied"]
    al[Cloud Audit Logs] --> sink[Log sink -> Pub/Sub] --> fn[Cloud Function<br/>disable canary SA key<br/>pending apply]
    al --> mon[Log metric -> alert policy -> email<br/>pending apply]
    gcs[(GCS backup bucket<br/>retention lock + CMEK)]
    fn --> gcs
  end

  host -. "canary AWS key used" .-> ct
  host -. "canary GCP key used" .-> al
  ev -.->|Storage Transfer nightly, no keys<br/>written, not applied| gcs
  chain -. "upload (planned)" .-> ev
  gh[GitHub Actions<br/>tests, gitleaks, Checkov] -. OIDC, read-only .-> AWS
```

## Security layers (defence in depth)

| Layer | AWS (required) | GCP (bonus) | Repo / CI |
|---|---|---|---|
| Identity | Least-privilege roles per component; canary user with explicit deny-all; no SSH (SSM); RDS IAM auth; CI via OIDC | Canary SA with zero roles; function SA scoped to one SA's keys; STS via federation | gitleaks + detect-private-key pre-commit and CI |
| Network | 3 tiers, DB without internet route, deny-by-default SGs, quarantine SG, WAF, flow logs | Function ingress internal-only | Dashboard binds to localhost |
| Data | 2 KMS CMKs (rotation), SSE-KMS everywhere, TLS-only bucket policies, Object Lock | Cloud KMS CMEK (90-day rotation), retention policy, public access prevention | Hash chain on every evidence record |
| Monitoring | CloudTrail (all regions, log validation), GuardDuty, CloudWatch, flow logs | Admin + Data Access audit logs, log metric, alert policy | Detector findings cite evidence record hashes |
| Response | Lambda: disable key, revoke sessions, quarantine, snapshot, record, alert | Function: disable key, record; alert policy email | `docs/runbooks/incident-response.md` |
| Recovery | AWS Backup daily, 7-day vault | Nightly cross-cloud copy into locked bucket | `docs/runbooks/restore-drill.md` |
| Cost | Budget alerts 50/80/100% + forecast; decoy stack toggle | Billing budget 50/80/100% | Teardown after every run |

## Trust boundaries

1. **MCP server ↔ agent/runner.** The server is untrusted code. Everything it returns
   (tool definitions, results) is treated as attacker-controlled input.
2. **Decoy host ↔ cloud control plane.** The host's credentials are canaries with zero
   permissions; its instance role can read one SSM parameter and nothing else.
3. **Evidence store ↔ everyone.** Write-once (S3 Object Lock; GCS retention policy on the bonus); even the
   containment function can only *add* incidents under `incidents/`.
4. **CI ↔ cloud.** Short-lived OIDC credentials, read-only, main branch only.
5. **Analyst laptop ↔ cloud.** Terraform runs here with the team's own SSO/MFA login; state
   (which contains canary secrets) never leaves the laptop or enters git.
