# infra/gcp: second cloud (lab Part B "two or more platforms")

Validated with `terraform validate` and Checkov (38 passed, 0 failed, 3 documented skips).
First apply in progress (2026-12-09) on project `triggerhunt-517217`, asia-south1.

| What | Why (syllabus) | File |
|---|---|---|
| Cloud KMS key, 90-day rotation; CMEK on bucket and Pub/Sub | CS II key management, encryption at rest | `kms.tf` |
| Backup bucket: retention policy (lockable), versioning, uniform access, public access prevented, access logs | CS V backup/DR; CFIR III preservation | `storage.tf` |
| Canary service account with **no roles** + key; Data Access audit logs on | CS IV detection; TI III IOC | `canary.tf` |
| Log metric + alert policy (email) **and** log sink -> Pub/Sub -> Cloud Function that disables the key and records the incident | CS IV SOAR | `detection.tf`, `playbooks/gcp_containment/` |
| Nightly Storage Transfer copy of the AWS evidence bucket, authenticating to AWS by web-identity federation (no keys) | CS V cross-cloud backup; CS III federation | `transfer.tf` + `infra/aws/crosscloud.tf` |
| Budget with 50/80/100% alerts | safety rule | `budget.tf` |

## Apply (once the project exists)

Terraform cannot enable the APIs it needs to read the project before it starts, so enable
these two first (one time per project):

```bash
gcloud services enable cloudresourcemanager.googleapis.com storagetransfer.googleapis.com serviceusage.googleapis.com
gcloud auth application-default login   # not needed in Cloud Shell
cd infra/gcp
cp terraform.tfvars.example terraform.tfvars   # project_id, alert_email, billing_account_id
terraform init
terraform apply
```

On a new project the first apply can stop with `SERVICE_DISABLED` (an API enabled seconds
earlier has not propagated) or `Cannot find metric(s)` for the alert policy (a new log metric takes
up to 10 minutes to appear). Wait a few minutes and run `terraform apply` again; it creates only
what is missing.

Cross-cloud copy, in this order:

1. Read the GCP transfer identity: `terraform output storage_transfer_sa_subject`.
2. In `infra/aws`: `terraform apply -var gcp_transfer_subject=<subject>`, then read `terraform output gcp_transfer_role_arn` and `terraform output evidence_bucket`.
3. Back in `infra/gcp`: set `aws_transfer_role_arn` and `aws_evidence_bucket` in tfvars and `terraform apply`.

Put the canary key on the decoy host (in the decoy home, like the AWS canary):

```bash
terraform output -raw canary_sa_key_json | base64 -d > canary-gcp.json
```

Copy it to `/opt/triggerhunt-decoy/home/.config/gcloud/application_default_credentials.json` on the decoy host, then delete the local copy.

## Fire the canary

```bash
gcloud auth activate-service-account --key-file canary-gcp.json
gcloud storage ls     # denied (no roles), but authenticated and logged
```

Expected: an email from the alert policy, the key disabled by the function, and
`incidents/gcp-inc-*.json` in the backup bucket.
