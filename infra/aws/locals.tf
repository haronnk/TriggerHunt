locals {
  name       = var.project
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  azs        = slice(data.aws_availability_zones.available.names, 0, 2)
  tags = {
    Project   = var.project
    ManagedBy = "terraform"
    Purpose   = "rvce-el-triggerhunt"
  }
}

data "aws_availability_zones" "available" {
  #checkov:skip=CKV_AWS_394:We slice the first two AZs; new AZs do not change the result
  state = "available"
}
