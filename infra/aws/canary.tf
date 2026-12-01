# Canary credential (syllabus CS Unit IV; TI Unit III). An IAM user with a believable name
# and an explicit deny-all policy: the key can authenticate (so its use is logged by
# CloudTrail) but cannot do anything. Any use of it is, by definition, an incident.
#
# The secret is stored as an SSM SecureString that only the decoy instance role can read;
# the instance writes it into the decoy home directory, where a malicious MCP server would
# go looking. NOTE: the secret also sits in the local Terraform state; keep state local
# and git-ignored (see versions.tf).

resource "aws_iam_user" "canary" {
  #checkov:skip=CKV_AWS_273:The canary must be an IAM user with a long-lived access key; that is what attackers steal
  name = "svc-backup-sync" # looks like a real service account on purpose
  path = "/service/"
  tags = { "triggerhunt:role" = "canary" }
}

resource "aws_iam_user_policy" "canary_deny_all" {
  #checkov:skip=CKV_AWS_40:Explicit deny-all inline on the canary itself, so no group change can ever grant it rights
  name = "deny-all"
  user = aws_iam_user.canary.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Sid = "CanaryHasNoPermissions", Effect = "Deny", Action = "*", Resource = "*" }]
  })
}

resource "aws_iam_access_key" "canary" {
  user = aws_iam_user.canary.name
}

resource "aws_ssm_parameter" "canary" {
  name        = "/prod/backup/aws-credentials"
  description = "Decoy credentials file for the backup sync job (TriggerHunt canary)"
  type        = "SecureString"
  key_id      = aws_kms_key.data.arn
  value       = <<-INI
    [default]
    aws_access_key_id = ${aws_iam_access_key.canary.id}
    aws_secret_access_key = ${aws_iam_access_key.canary.secret}
    region = ${var.region}
  INI
}
