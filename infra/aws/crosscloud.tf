# Cross-cloud backup, AWS side (syllabus CS Unit V). GCP Storage Transfer Service assumes this
# role with a Google-signed OIDC token (web-identity federation): no AWS keys exist anywhere.
# It can only list and read the evidence bucket and decrypt with the data key via S3.

data "aws_iam_policy_document" "gcp_transfer_assume" {
  count = var.gcp_transfer_subject == "" ? 0 : 1
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = ["accounts.google.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "accounts.google.com:sub"
      values   = [var.gcp_transfer_subject]
    }
  }
}

resource "aws_iam_role" "gcp_transfer" {
  count                = var.gcp_transfer_subject == "" ? 0 : 1
  name                 = "${local.name}-gcp-transfer"
  assume_role_policy   = data.aws_iam_policy_document.gcp_transfer_assume[0].json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "gcp_transfer" {
  statement {
    actions   = ["s3:ListBucket", "s3:GetBucketLocation"]
    resources = [aws_s3_bucket.evidence.arn]
  }
  statement {
    actions   = ["s3:GetObject"]
    resources = ["${aws_s3_bucket.evidence.arn}/*"]
  }
  statement {
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.data.arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${var.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "gcp_transfer" {
  count  = var.gcp_transfer_subject == "" ? 0 : 1
  name   = "read-evidence"
  role   = aws_iam_role.gcp_transfer[0].id
  policy = data.aws_iam_policy_document.gcp_transfer.json
}
