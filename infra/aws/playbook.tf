# Containment Lambda (code: playbooks/aws_containment/handler.py, unit-tested with moto).
# Least privilege: each action is scoped to the one user, role, topic, bucket prefix or tag
# it needs.

data "archive_file" "containment" {
  type        = "zip"
  source_file = "${path.module}/../../playbooks/aws_containment/handler.py"
  output_path = "${path.module}/.build/containment.zip"
}

resource "aws_cloudwatch_log_group" "containment" {
  #checkov:skip=CKV_AWS_338:30 days; each incident is also written to the Object Lock evidence bucket
  name              = "/aws/lambda/${local.name}-containment"
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "containment" {
  name               = "${local.name}-containment"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "containment" {
  statement {
    sid       = "OwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.containment.arn}:*"]
  }
  statement {
    sid       = "DisableCanaryKey"
    actions   = ["iam:ListAccessKeys", "iam:UpdateAccessKey"]
    resources = [aws_iam_user.canary.arn]
  }
  statement {
    sid       = "RevokeDecoySessions"
    actions   = ["iam:PutRolePolicy"]
    resources = [aws_iam_role.decoy.arn]
  }
  statement {
    sid       = "FindInstances"
    actions   = ["ec2:DescribeInstances"]
    resources = ["*"] # Describe* calls do not support resource-level permissions
  }
  statement {
    sid       = "QuarantineProjectInstances"
    actions   = ["ec2:ModifyInstanceAttribute"]
    resources = ["arn:${local.partition}:ec2:${var.region}:${local.account_id}:instance/*"]
    condition {
      test     = "StringEquals"
      variable = "aws:ResourceTag/Project"
      values   = [var.project]
    }
  }
  statement {
    sid       = "QuarantineSecurityGroup"
    actions   = ["ec2:ModifyInstanceAttribute"]
    resources = [aws_security_group.quarantine.arn]
  }
  statement {
    sid     = "ForensicSnapshots"
    actions = ["ec2:CreateSnapshot"]
    resources = [
      "arn:${local.partition}:ec2:${var.region}:${local.account_id}:volume/*",
      "arn:${local.partition}:ec2:${var.region}::snapshot/*",
    ]
  }
  statement {
    sid       = "TagSnapshotsOnCreate"
    actions   = ["ec2:CreateTags"]
    resources = ["arn:${local.partition}:ec2:${var.region}::snapshot/*"]
    condition {
      test     = "StringEquals"
      variable = "ec2:CreateAction"
      values   = ["CreateSnapshot"]
    }
  }
  statement {
    sid       = "RecordIncident"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.evidence.arn}/incidents/*"]
  }
  statement {
    sid       = "Alert"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.alerts.arn]
  }
  statement {
    sid       = "UseDataKey" # S3 SSE-KMS writes and encrypted SNS publish; also lets EBS snapshots inherit encryption
    actions   = ["kms:GenerateDataKey", "kms:Decrypt", "kms:CreateGrant", "kms:DescribeKey"]
    resources = [aws_kms_key.data.arn]
  }
}

resource "aws_iam_role_policy" "containment" {
  name   = "containment-playbook"
  role   = aws_iam_role.containment.id
  policy = data.aws_iam_policy_document.containment.json
}

resource "aws_lambda_function" "containment" {
  #checkov:skip=CKV_AWS_116:EventBridge and log-subscription retries suffice; each run also writes an incident record
  #checkov:skip=CKV_AWS_117:Needs public AWS APIs only; a VPC would need NAT or endpoints for no security gain
  #checkov:skip=CKV_AWS_115:New accounts have a 10-execution Lambda limit, so no reservation is possible; set lambda_reserved_concurrency=5 once raised
  #checkov:skip=CKV_AWS_272:Code signing is out of scope; the zip is built from reviewed code in this repo
  function_name                  = "${local.name}-containment"
  role                           = aws_iam_role.containment.arn
  runtime                        = "python3.12"
  handler                        = "handler.lambda_handler"
  filename                       = data.archive_file.containment.output_path
  source_code_hash               = data.archive_file.containment.output_base64sha256
  timeout                        = 60
  memory_size                    = 256
  reserved_concurrent_executions = var.lambda_reserved_concurrency # -1 = none; 5 bounds blast radius once the account limit allows
  kms_key_arn                    = aws_kms_key.data.arn # encrypts the environment variables

  environment {
    variables = {
      PROJECT          = var.project
      CANARY_USER      = aws_iam_user.canary.name
      CANARY_KEY_ID    = aws_iam_access_key.canary.id
      QUARANTINE_SG_ID = aws_security_group.quarantine.id
      DECOY_ROLE_NAME  = aws_iam_role.decoy.name
      SNS_TOPIC_ARN    = aws_sns_topic.alerts.arn
      EVIDENCE_BUCKET  = aws_s3_bucket.evidence.id
    }
  }

  tracing_config { mode = "Active" }
  depends_on = [aws_cloudwatch_log_group.containment]
}
