# CloudTrail (syllabus CS Unit IV, CFIR Unit IV): every region, management events (read and
# write) plus object-level events on the evidence bucket. Log file validation produces
# signed digest files, so tampering with the trail itself is detectable (forensics).
# Also streamed to CloudWatch Logs so detection.tf can react within minutes.

resource "aws_cloudwatch_log_group" "trail" {
  #checkov:skip=CKV_AWS_338:30 days in CloudWatch for a student lab; CloudTrail S3 copy is kept 90 days, evidence goes to Object Lock
  name              = "/${local.name}/cloudtrail"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

data "aws_iam_policy_document" "trail_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "trail_logs" {
  name               = "${local.name}-cloudtrail-to-logs"
  assume_role_policy = data.aws_iam_policy_document.trail_assume.json
}

data "aws_iam_policy_document" "trail_logs" {
  statement {
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.trail.arn}:*"]
  }
}

resource "aws_iam_role_policy" "trail_logs" {
  name   = "write-cloudtrail-logs"
  role   = aws_iam_role.trail_logs.id
  policy = data.aws_iam_policy_document.trail_logs.json
}

resource "aws_cloudtrail" "main" {
  #checkov:skip=CKV_AWS_252:Alerting is driven by EventBridge and a log subscription, not per-file SNS notifications
  name                          = local.name
  s3_bucket_name                = aws_s3_bucket.trail.id
  is_multi_region_trail         = true
  include_global_service_events = true # IAM and STS live here: canary use shows up
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.logs.arn
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.trail.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.trail_logs.arn

  event_selector {
    read_write_type           = "All"
    include_management_events = true
    data_resource {
      type   = "AWS::S3::Object"
      values = ["${aws_s3_bucket.evidence.arn}/"]
    }
  }

  depends_on = [aws_s3_bucket_policy.trail]
}
