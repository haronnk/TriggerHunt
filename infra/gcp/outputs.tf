output "backup_bucket" { value = google_storage_bucket.backup.name }
output "canary_sa_email" { value = google_service_account.canary.email }
output "canary_sa_key_json" {
  description = "Decoy key file content for the decoy host: terraform output -raw canary_sa_key_json | base64 -d"
  value       = google_service_account_key.canary.private_key
  sensitive   = true
}
output "storage_transfer_sa_subject" {
  description = "Paste into infra/aws variable gcp_transfer_subject to let GCP assume the AWS read role."
  value       = data.google_storage_transfer_project_service_account.sts.subject_id
}
output "containment_function" { value = google_cloudfunctions2_function.containment.name }
