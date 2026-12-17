# Detection -> response (syllabus CS Unit IV), two independent paths:
#   1. Log-based metric + Cloud Monitoring alert policy -> email (alerting only)
#   2. Log sink -> Pub/Sub -> Cloud Function: disables the canary key, records the incident

locals {
  canary_filter = "protoPayload.authenticationInfo.principalEmail=\"${google_service_account.canary.email}\""
}

# ---------------------------------------------------------------- path 1: alert

resource "google_logging_metric" "canary" {
  name   = "triggerhunt/canary-sa-used"
  filter = local.canary_filter
  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }
}

resource "google_monitoring_notification_channel" "email" {
  display_name = "TriggerHunt alerts"
  type         = "email"
  labels       = { email_address = var.alert_email }
}

resource "google_monitoring_alert_policy" "canary" {
  display_name = "TriggerHunt: canary service account used"
  combiner     = "OR"
  conditions {
    display_name = "canary SA authenticated"
    condition_threshold {
      filter          = "metric.type=\"logging.googleapis.com/user/${google_logging_metric.canary.name}\" AND resource.type=\"global\""
      comparison      = "COMPARISON_GT"
      threshold_value = 0
      duration        = "0s"
      aggregations {
        alignment_period   = "60s"
        per_series_aligner = "ALIGN_SUM"
      }
    }
  }
  notification_channels = [google_monitoring_notification_channel.email.id]
  documentation {
    content   = "The zero-permission canary service account was used. The containment function disables its key; see incidents/ in the backup bucket."
    mime_type = "text/markdown"
  }
}

# ---------------------------------------------------------------- path 2: contain

resource "google_pubsub_topic" "canary" {
  name         = "triggerhunt-canary-events"
  kms_key_name = google_kms_crypto_key.data.id
  depends_on   = [google_kms_crypto_key_iam_member.pubsub]
}

resource "google_logging_project_sink" "canary" {
  name                   = "triggerhunt-canary"
  destination            = "pubsub.googleapis.com/${google_pubsub_topic.canary.id}"
  filter                 = local.canary_filter
  unique_writer_identity = true
}

resource "google_pubsub_topic_iam_member" "sink_publisher" {
  topic  = google_pubsub_topic.canary.id
  role   = "roles/pubsub.publisher"
  member = google_logging_project_sink.canary.writer_identity
}

# Function runtime identity: may disable keys of the canary SA only, and write incidents.
resource "google_service_account" "containment" {
  account_id   = "triggerhunt-containment"
  display_name = "TriggerHunt containment function"
  depends_on   = [google_project_service.apis]
}

resource "google_service_account_iam_member" "containment_keys" {
  service_account_id = google_service_account.canary.name
  role               = "roles/iam.serviceAccountKeyAdmin" # scoped to this one SA, not the project
  member             = "serviceAccount:${google_service_account.containment.email}"
}

resource "google_storage_bucket_iam_member" "containment_writer" {
  bucket = google_storage_bucket.backup.name
  role   = "roles/storage.objectCreator"
  member = "serviceAccount:${google_service_account.containment.email}"
}

resource "google_project_iam_member" "containment_events" {
  for_each = toset(["roles/eventarc.eventReceiver", "roles/run.invoker", "roles/logging.logWriter"])
  project  = var.project_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.containment.email}"
}

data "archive_file" "containment" {
  type        = "zip"
  output_path = "${path.module}/.build/gcp_containment.zip"
  source {
    content  = file("${path.module}/../../playbooks/gcp_containment/main.py")
    filename = "main.py"
  }
  source {
    content  = file("${path.module}/../../playbooks/gcp_containment/requirements.txt")
    filename = "requirements.txt"
  }
}

resource "google_storage_bucket" "functions_src" {
  #checkov:skip=CKV_GCP_62:Holds only build artefacts generated from this repo
  name                        = "${var.project_id}-triggerhunt-fn-src"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = true
  versioning { enabled = true }
}

resource "google_storage_bucket_object" "containment" {
  name   = "containment-${data.archive_file.containment.output_md5}.zip"
  bucket = google_storage_bucket.functions_src.name
  source = data.archive_file.containment.output_path
}

resource "google_cloudfunctions2_function" "containment" {
  name     = "triggerhunt-containment"
  location = var.region

  build_config {
    runtime     = "python312"
    entry_point = "entrypoint"
    source {
      storage_source {
        bucket = google_storage_bucket.functions_src.name
        object = google_storage_bucket_object.containment.name
      }
    }
  }

  service_config {
    max_instance_count             = 2
    available_memory               = "256M"
    timeout_seconds                = 60
    service_account_email          = google_service_account.containment.email
    ingress_settings               = "ALLOW_INTERNAL_ONLY"
    all_traffic_on_latest_revision = true
    environment_variables = {
      CANARY_SA_EMAIL = google_service_account.canary.email
      EVIDENCE_BUCKET = google_storage_bucket.backup.name
      PROJECT_ID      = var.project_id
    }
  }

  event_trigger {
    trigger_region        = var.region
    event_type            = "google.cloud.pubsub.topic.v1.messagePublished"
    pubsub_topic          = google_pubsub_topic.canary.id
    retry_policy          = "RETRY_POLICY_RETRY"
    service_account_email = google_service_account.containment.email
  }

  depends_on = [google_project_service.apis]
}
