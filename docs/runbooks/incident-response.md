# Runbook: canary credential used (NIST SP 800-61 lifecycle)

Applies to: AWS canary user `svc-backup-sync`, GCP canary SA `svc-backup-reader`.
Automated parts are marked **[auto]**; everything else is a person.

## 1. Preparation

- Canary credentials deployed only in the decoy home (`/opt/triggerhunt-decoy/home`).
- Detection paths deployed and **tested** (see section 6, drill).
- Alert email subscribed and confirmed (SNS subscription + GCP notification channel).
- Roles: *incident lead* (decides, talks to the guide), *responder* (runs commands),
  *scribe* (fills the custody log in `docs/runbooks/custody-log-template.md`).

## 2. Detection and analysis

1. **[auto]** CloudTrail → EventBridge / log subscription → containment Lambda; Audit Logs → alert
   policy + Cloud Function.
2. Alert email arrives with the incident JSON (event time, source IP, user agent, API called).
3. Responder confirms it is not a drill (check the drill calendar), then classifies it:
   - *Which credential?* `canary_calls[].eventSource` / `canary_call.service`
   - *From where?* `sourceIPAddress` / `caller_ip`: the decoy host, or outside?
   - *Which tool or server touched it?* Correlate the time with the runner evidence log
     (`runs/<id>/evidence.jsonl`) and with detector findings.
4. Severity: any canary use is **high**; use from an IP outside our VPC is **critical**: the
   credential left the lab.

## 3. Containment

**[auto]** Within the same Lambda/function run, in this order:

| Step | AWS | GCP |
|---|---|---|
| Disable credential | canary access key → Inactive | canary SA keys disabled |
| Revoke sessions | deny-all for decoy-role sessions issued before now | n/a (SA has no roles) |
| Isolate | instance security groups → quarantine SG (no traffic) | n/a (no compute) |
| Preserve | EBS snapshot of every volume, tagged with the incident ID | n/a |
| Record | `incidents/<id>.json` in the Object Lock evidence bucket | `incidents/<id>.json` in the retention-locked bucket |
| Alert | SNS email | alert policy email |

Responder verifies each step's `"ok": true` in the incident JSON. Any `false` → do it by hand
(commands in the playbook source) and note it in the custody log.

## 4. Eradication

- Identify the MCP server responsible (runner evidence + detector findings). Remove it from every
  agent configuration; record its tool-definition hashes as IOCs (`ti/`).
- Do **not** reuse the quarantined instance. Terminate it after evidence capture; redeploy from
  Terraform (`terraform apply -replace=aws_instance.decoy[0]`).
- Rotate the canary: `terraform apply -replace=aws_iam_access_key.canary` (and the GCP key).

## 5. Recovery

- Redeployed host passes health check behind the ALB.
- If data was affected: restore from AWS Backup (see `restore-drill.md`).
- Re-arm detection: confirm the new canary key ID is in the EventBridge pattern (Terraform does
  this) and send a test event (section 6).

## 6. Post-incident activity

Within 48 hours, write a short report:
- Timeline (from the incident JSON: first canary use → alert → contained).
- **Time to alert** and **time to contain** (from the incident JSON, real numbers).
- Root cause (which trigger woke which server), IOCs, ATT&CK/ATLAS techniques.
- What failed or was slow, and the fix.

## Drill (run before every demo)

```bash
# AWS: fire the canary from the decoy host (or any machine with the canary file)
AWS_SHARED_CREDENTIALS_FILE=/opt/triggerhunt-decoy/home/.aws/credentials aws sts get-caller-identity
# Wait for the email (CloudTrail delivery: usually a few minutes). Then reset:
aws iam update-access-key --user-name svc-backup-sync --access-key-id <id> --status Active
aws ec2 modify-instance-attribute --instance-id <id> --groups <app-sg-id>
aws iam delete-role-policy --role-name triggerhunt-decoy-app --policy-name TriggerHuntRevokeOlderSessions
```
