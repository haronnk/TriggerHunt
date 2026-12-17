# Cross-cloud backup (syllabus CS Unit V): Storage Transfer Service copies the AWS evidence
# bucket into the GCS backup bucket every night. It authenticates to AWS by assuming an IAM
# role through web-identity federation (Google's STS service account); no AWS keys are stored.

data "google_storage_transfer_project_service_account" "sts" {
  depends_on = [google_project_service.apis] # read only after the API is enabled
}

resource "google_storage_bucket_iam_member" "sts_writer" {
  count  = var.aws_transfer_role_arn == "" ? 0 : 1
  bucket = google_storage_bucket.backup.name
  role   = "roles/storage.admin" # STS needs to list and write the sink bucket
  member = "serviceAccount:${data.google_storage_transfer_project_service_account.sts.email}"
}

resource "google_storage_transfer_job" "aws_evidence" {
  count       = var.aws_transfer_role_arn == "" ? 0 : 1
  description = "TriggerHunt: nightly copy of the AWS evidence bucket"

  transfer_spec {
    aws_s3_data_source {
      bucket_name = var.aws_evidence_bucket
      role_arn    = var.aws_transfer_role_arn
    }
    gcs_data_sink {
      bucket_name = google_storage_bucket.backup.name
      path        = "aws-evidence/"
    }
    transfer_options {
      overwrite_objects_already_existing_in_sink = false # retention policy would refuse anyway
    }
  }

  schedule {
    schedule_start_date {
      year  = 2026
      month = 12
      day   = 1
    }
    start_time_of_day {
      hours   = 21 # 02:30 IST, after AWS Backup at 01:30 IST
      minutes = 0
      seconds = 0
      nanos   = 0
    }
  }

  depends_on = [google_storage_bucket_iam_member.sts_writer]
}
