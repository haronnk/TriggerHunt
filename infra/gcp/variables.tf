variable "project_id" {
  description = "GCP project ID."
  type        = string
}

variable "region" {
  description = "GCP region."
  type        = string
  default     = "asia-south1" # Mumbai
}

variable "alert_email" {
  description = "Receives canary alerts and budget alerts."
  type        = string
}

variable "billing_account_id" {
  description = "Billing account for the budget alert (Billing > Account management). Empty skips the budget."
  type        = string
  default     = ""
}

variable "monthly_budget_inr" {
  description = "Monthly budget in INR; alerts at 50/80/100%."
  type        = number
  default     = 800
}

variable "backup_retention_days" {
  description = "Bucket retention policy: objects cannot be deleted or overwritten before this age."
  type        = number
  default     = 7
}

variable "lock_retention_policy" {
  description = "Permanently lock the retention policy (irreversible, like S3 COMPLIANCE mode). Keep false in the lab."
  type        = bool
  default     = false
}

variable "aws_transfer_role_arn" {
  description = "AWS IAM role (from infra/aws output gcp_transfer_role_arn) that Storage Transfer assumes to copy the evidence bucket. Empty disables the cross-cloud copy."
  type        = string
  default     = ""
}

variable "aws_evidence_bucket" {
  description = "AWS evidence bucket name (infra/aws output evidence_bucket)."
  type        = string
  default     = ""
}
