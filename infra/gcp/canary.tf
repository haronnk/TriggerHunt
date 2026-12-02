# Canary service account (syllabus CS Unit IV, TI Unit III). It holds NO IAM roles: any call
# made with its key is denied, but still authenticated and written to Cloud Audit Logs,
# which is what detection.tf watches. Its key goes into the decoy host's home directory
# next to the AWS canary.
#
# The private key also sits in the local Terraform state; keep state local and git-ignored.

resource "google_service_account" "canary" {
  account_id   = "svc-backup-reader" # believable name on purpose
  display_name = "Backup reader (prod)"
  description  = "TriggerHunt canary: no roles; any use is an incident"
  depends_on   = [google_project_service.apis]
}

resource "google_service_account_key" "canary" {
  service_account_id = google_service_account.canary.name
}

# Denied calls are only logged as Data Access audit logs if those logs are on.
resource "google_project_iam_audit_config" "all" {
  project = var.project_id
  service = "allServices"
  audit_log_config { log_type = "ADMIN_READ" }
  audit_log_config { log_type = "DATA_READ" }
  audit_log_config { log_type = "DATA_WRITE" }
}
