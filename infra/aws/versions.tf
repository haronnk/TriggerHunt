terraform {
  required_version = ">= 1.9"
  required_providers {
    aws     = { source = "hashicorp/aws", version = "~> 6.0" }
    archive = { source = "hashicorp/archive", version = "~> 2.7" }
  }
  # State stays LOCAL and git-ignored on purpose: it contains the canary key's secret.
  # (Zero-permission by design, but still never commit it.) A remote S3 backend can be
  # added later with: terraform init -migrate-state.
}

provider "aws" {
  region = var.region
  default_tags {
    tags = local.tags
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
