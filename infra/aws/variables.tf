variable "project" {
  description = "Name prefix and Project tag for every resource."
  type        = string
  default     = "triggerhunt"
}

variable "region" {
  description = "AWS region."
  type        = string
  default     = "ap-southeast-2" # Sydney: the org SCP blocks EC2 in Mumbai (ap-south-1)
}

variable "alert_email" {
  description = "Receives budget alerts and incident notifications (confirm the SNS subscription email)."
  type        = string
}

variable "admin_cidr" {
  description = "Only this CIDR can reach the decoy web app (e.g. your lab's public IP/32). Never 0.0.0.0/0."
  type        = string
  validation {
    condition     = can(cidrhost(var.admin_cidr, 0)) && var.admin_cidr != "0.0.0.0/0"
    error_message = "admin_cidr must be a valid CIDR and must not be 0.0.0.0/0."
  }
}

variable "monthly_budget_usd" {
  description = "Monthly cost budget; alerts at 50/80/100% actual and 100% forecast."
  type        = number
  default     = 10
}

variable "enable_decoy_app" {
  description = "Decoy production stack (EC2 + ALB + WAF + RDS). The costly part: turn off between demos."
  type        = bool
  default     = true
}

variable "enable_guardduty" {
  description = "GuardDuty detector (30-day free trial per account, then paid)."
  type        = bool
  default     = true
}

variable "acm_certificate_arn" {
  description = "Optional ACM certificate for HTTPS on the ALB. Empty = HTTP only (restricted to admin_cidr)."
  type        = string
  default     = ""
}

variable "evidence_retention_days" {
  description = "S3 Object Lock default retention for evidence objects."
  type        = number
  default     = 7
}

variable "object_lock_mode" {
  description = "GOVERNANCE (privileged users can override; right for a student lab) or COMPLIANCE (nobody can, not even root)."
  type        = string
  default     = "GOVERNANCE"
  validation {
    condition     = contains(["GOVERNANCE", "COMPLIANCE"], var.object_lock_mode)
    error_message = "object_lock_mode must be GOVERNANCE or COMPLIANCE."
  }
}

variable "github_repository" {
  description = "owner/repo allowed to assume the CI role via GitHub OIDC. Empty disables it."
  type        = string
  default     = "haronnk/TriggerHunt"
}

variable "gcp_transfer_subject" {
  description = "Subject ID of GCP's Storage Transfer service account (infra/gcp output storage_transfer_sa_subject). Empty disables the cross-cloud copy role."
  type        = string
  default     = ""
}

variable "lambda_reserved_concurrency" {
  description = "Reserved concurrency for the containment Lambda. -1 = none (required on new accounts, whose limit is 10)."
  type        = number
  default     = -1
}
