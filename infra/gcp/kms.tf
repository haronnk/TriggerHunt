# Cloud KMS (syllabus CS Unit II): customer-managed key for the backup bucket and Pub/Sub,
# rotated every 90 days.

resource "google_kms_key_ring" "main" {
  name       = "triggerhunt"
  location   = var.region
  depends_on = [google_project_service.apis]
}

resource "google_kms_crypto_key" "data" {
  #checkov:skip=CKV_GCP_82:Lab teardown must be possible; destroying a key only schedules version destruction (24h+ delay)
  name            = "triggerhunt-data"
  key_ring        = google_kms_key_ring.main.id
  rotation_period = "7776000s" # 90 days
  lifecycle {
    prevent_destroy = false # lab: allow teardown (key versions are scheduled for destruction, not deleted at once)
  }
}

# Service agents that encrypt with the key on our behalf.
data "google_storage_project_service_account" "gcs" {}

resource "google_kms_crypto_key_iam_member" "gcs" {
  crypto_key_id = google_kms_crypto_key.data.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${data.google_storage_project_service_account.gcs.email_address}"
}

resource "google_kms_crypto_key_iam_member" "pubsub" {
  crypto_key_id = google_kms_crypto_key.data.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:service-${data.google_project.this.number}@gcp-sa-pubsub.iam.gserviceaccount.com"
}
