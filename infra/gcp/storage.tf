# Backup / evidence copy bucket (syllabus CS Unit V: cross-cloud backup; CFIR Unit III:
# preservation). A retention policy makes objects undeletable and unchangeable until
# backup_retention_days have passed; locking it makes that permanent, the GCS equivalent of
# S3 Object Lock in COMPLIANCE mode. CMEK, uniform access, public access prevented.

resource "google_storage_bucket" "backup" {
  name                        = "${var.project_id}-triggerhunt-backup"
  location                    = var.region
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  versioning { enabled = true }

  retention_policy {
    retention_period = var.backup_retention_days * 86400
    is_locked        = var.lock_retention_policy
  }

  encryption {
    default_kms_key_name = google_kms_crypto_key.data.id
  }

  lifecycle_rule {
    condition {
      age                = 90
      with_state         = "ARCHIVED"
      num_newer_versions = 3
    }
    action { type = "Delete" }
  }

  logging {
    log_bucket = google_storage_bucket.access_logs.name
  }

  depends_on = [google_kms_crypto_key_iam_member.gcs]
}

resource "google_storage_bucket" "access_logs" {
  #checkov:skip=CKV_GCP_62:This IS the access-log bucket; logging it into itself would loop
  name                        = "${var.project_id}-triggerhunt-access-logs"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true
  versioning { enabled = true }
  lifecycle_rule {
    condition { age = 30 }
    action { type = "Delete" }
  }
}

# The GCS service writes access logs into the log bucket.
resource "google_storage_bucket_iam_member" "access_log_writer" {
  bucket = google_storage_bucket.access_logs.name
  role   = "roles/storage.objectCreator"
  member = "group:cloud-storage-analytics@google.com"
}
