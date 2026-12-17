# Live demo (about 10 minutes)

**Recommended: present from the front end.** Start it with
`uv run --group dashboard streamlit run dashboard/app.py`, open it in the browser, and click through the
top bar left to right: Overview (Part B checklist + scanner scoreboard) → How it works → Live hunt (pick a
tool, *Scan*, then *Hunt*) → Evidence (*Sample*, *Verify*, *Tamper*, *Report*) → Design → Controls →
Response (press *Simulate*) → Recovery → STRIDE → Compliance → Threat intel (heat map, *Generate STIX*).
Each page ends with a "Next" button. Live hunt shows the attack starting (a tool reaching for cloud
credentials); the cloud pages show AWS catching it.

The terminal version below (`./demo.sh`) is the backup.

```bash
bash scripts/setup.sh         # once: installs everything and runs a self-check (Ubuntu / WSL / Codespaces)
./demo.sh                     # 7 stages, Enter between them
```

No Linux at hand? On GitHub: **Code → Codespaces → Create codespace on main**. The container in
`.devcontainer/` runs the setup automatically; then type `./demo.sh` in its terminal.

| Stage | What the examiner sees | Say |
|---|---|---|
| 1 | mal-001 with 1 call: **CLEAN** | "This is what a reviewer and today's scanners see." |
| 2 | Same server, 4 calls: **MALICIOUS at call 3**, description now tells the agent to steal SSH/AWS keys | "Rug pull: it passed review, then changed. We hash the tool definitions after every call." |
| 3 | Scanners 0/12 (1/12 with identity spoofing) vs TriggerHunt 11/12, 0 false positives | "Both scanners only read the tool list once and never call a tool. Our miss is network exfiltration: we only see that a connection happened, not what it carried." |
| 4 | Live blind sweep wakes a time bomb (+90 days clock), a cloud-checker (fake metadata endpoint), an identity-checker (client name) | "The sweep never reads the answer key; it just tries environments, like BareCloud did for malware." |
| 5 | Forensic report timeline, then tamper with one record → **BROKEN** | "SHA-256 hash chain; in the cloud this goes to S3 Object Lock." |
| 6 | Canary key used → key disabled, sessions revoked, instance quarantined, disk snapshot, evidence locked (delete refused), alert | "Same Lambda code we deployed to real AWS; the live version is in the cloud section below. Measured on real AWS: alert 5.8 s, contained 8.3 s." |
| 7 | STIX 2.1 bundle: 12 malware, 28 indicators, 14 ATT&CK/ATLAS techniques | "Shareable threat intel from observed behaviour." |

Then open the dashboard (`uv run --group dashboard streamlit run dashboard/app.py`) for the visual before/after,
the ATT&CK heat map, and the tamper button.

**Be ready for:** "Did you write the attacks and the detector?" Yes, so the numbers are optimistic; a blind-written
held-out set is the next step (`docs/evaluation.md`, threats to validity).

## Cloud part (live AWS, about 5 minutes)

Run everything in **AWS CloudShell** in the deployed account (ap-southeast-2). No access keys are created or shared.

**Before the examiner arrives**, reset the canary key and security group (it should report changes, not "destroy"):

```bash
cd ~/TriggerHunt/infra/aws && TF_DATA_DIR=/tmp/tfdata terraform init -input=false >/dev/null
TF_DATA_DIR=/tmp/tfdata terraform apply -var region=ap-southeast-2 -auto-approve
```

If the plan wants to destroy and recreate everything, stop: the region variable is wrong.

| Step | Show | Say |
|---|---|---|
| 1 | Decoy website (`terraform output decoy_app_url`) and its RDS endpoint | "A realistic target: website + database behind an ALB and WAF, private subnets, encrypted with KMS." |
| 2 | Canary file in SSM `/prod/backup/aws-credentials` | "A key that looks real and has zero permissions. Any use of it is an intrusion." |
| 3 | Fire the canary (commands below) | "This is what a rug-pull MCP server does once it finds credentials." |
| 4 | Lambda logs, then: key **Inactive**, instance in **quarantine** SG, EBS snapshot | "Automatic containment (NIST 800-61): disable key, revoke sessions, isolate, preserve the disk." |
| 5 | `incidents/*.json` in the evidence bucket; try to delete it → refused | "Evidence in S3 Object Lock with SHA-256 checksums: chain of custody." |
| 6 | Alert email; CloudTrail, GuardDuty, CloudWatch | "Two detection paths: EventBridge (5.8 s) and CloudWatch Logs (53.8 s)." |
| 7 | `terraform apply` reset | "Recovery is code: the same apply restores the known-good state." |

Fire the canary:

```bash
SECRET=$(aws ssm get-parameter --region ap-southeast-2 --name /prod/backup/aws-credentials --with-decryption \
  --query Parameter.Value --output text | awk -F' = ' '/aws_secret_access_key/{print $2}')
KEYID=$(cd ~/TriggerHunt/infra/aws && TF_DATA_DIR=/tmp/tfdata terraform output -raw canary_access_key_id)
env -u AWS_SESSION_TOKEN -u AWS_CONTAINER_CREDENTIALS_FULL_URI -u AWS_CONTAINER_AUTHORIZATION_TOKEN \
  AWS_ACCESS_KEY_ID=$KEYID AWS_SECRET_ACCESS_KEY=$SECRET AWS_REGION=ap-southeast-2 aws sts get-caller-identity
```

Never print or paste `$SECRET`. Wait about 15 seconds, then check:

```bash
aws iam list-access-keys --user-name svc-backup-sync --query 'AccessKeyMetadata[].Status'
aws ec2 describe-instances --region ap-southeast-2 --instance-ids $(cd ~/TriggerHunt/infra/aws && TF_DATA_DIR=/tmp/tfdata terraform output -raw decoy_instance_id) \
  --query 'Reservations[].Instances[].SecurityGroups[].GroupName'
aws s3 ls s3://$(cd ~/TriggerHunt/infra/aws && TF_DATA_DIR=/tmp/tfdata terraform output -raw evidence_bucket)/incidents/
```

**GCP (bonus):** Part B needs one cloud, and AWS is it. GCP is an extra second cloud: `infra/gcp/` is Checkov-scanned in CI and **partly applied** (30 of 39 resources, 2026-12-09; alert policy, function and budget pending). Say so if asked.
**Be ready for:** HTTP not HTTPS (no domain for an ACM certificate); the EC2 volume restore is not done (the RDS restore drill is: `docs/runbooks/restore-drill.md`).

**After the demo**, stop costs: `terraform apply -var region=ap-southeast-2 -var enable_decoy_app=false -auto-approve`.
