output "decoy_app_url" {
  description = "Decoy web app (reachable from admin_cidr only)."
  value       = var.enable_decoy_app ? "http://${aws_lb.decoy[0].dns_name}" : null
}

output "decoy_instance_id" {
  description = "Open a shell with: aws ssm start-session --target <id>"
  value       = var.enable_decoy_app ? aws_instance.decoy[0].id : null
}

output "evidence_bucket" { value = aws_s3_bucket.evidence.id }
output "cloudtrail_name" { value = aws_cloudtrail.main.name }
output "canary_user" { value = aws_iam_user.canary.name }
output "canary_access_key_id" {
  description = "Not secret by itself; the secret is only in SSM and local state."
  value       = aws_iam_access_key.canary.id
}
output "alerts_topic_arn" { value = aws_sns_topic.alerts.arn }
output "containment_lambda" { value = aws_lambda_function.containment.function_name }
output "quarantine_security_group" { value = aws_security_group.quarantine.id }
output "github_ci_role_arn" {
  value = var.github_repository == "" ? null : aws_iam_role.github_ci[0].arn
}
output "gcp_transfer_role_arn" {
  description = "Paste into infra/gcp variable aws_transfer_role_arn."
  value       = var.gcp_transfer_subject == "" ? null : aws_iam_role.gcp_transfer[0].arn
}
