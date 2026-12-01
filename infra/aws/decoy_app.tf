# Decoy "production" stack (lab Part B: website + database + backup):
#   ALB (+ WAF managed rules) -> EC2 web app (IMDSv2 only, no SSH, Session Manager access)
#   -> RDS PostgreSQL (encrypted, private subnets, IAM auth, AWS-managed master password).
# The EC2 host is also where MCP servers run during "realistic environment" experiments: it has a
# live IMDSv2 endpoint and canary credentials in the decoy home, like a real prod box would.

# The instance role is always created (the playbook revokes its sessions); the rest is optional.
data "aws_iam_policy_document" "ec2_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "decoy" {
  name               = "${local.name}-decoy-app"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume.json
}

resource "aws_iam_role_policy_attachment" "decoy_ssm" {
  role       = aws_iam_role.decoy.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore" # shell via Session Manager, no port 22
}

data "aws_iam_policy_document" "decoy" {
  statement {
    sid       = "ReadCanaryFile"
    actions   = ["ssm:GetParameter"]
    resources = [aws_ssm_parameter.canary.arn]
  }
  statement {
    sid       = "DecryptCanaryFile"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.data.arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["ssm.${var.region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "decoy" {
  name   = "read-canary-only"
  role   = aws_iam_role.decoy.id
  policy = data.aws_iam_policy_document.decoy.json
}

resource "aws_iam_instance_profile" "decoy" {
  name = "${local.name}-decoy-app"
  role = aws_iam_role.decoy.name
}

data "aws_ssm_parameter" "al2023" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_instance" "decoy" {
  count                  = var.enable_decoy_app ? 1 : 0
  ami                    = data.aws_ssm_parameter.al2023.value
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.app[0].id
  vpc_security_group_ids = [aws_security_group.app.id]
  iam_instance_profile   = aws_iam_instance_profile.decoy.name
  monitoring             = true
  ebs_optimized          = true

  metadata_options {
    http_tokens                 = "required" # IMDSv2 only (blocks SSRF-style IMDSv1 theft)
    http_put_response_hop_limit = 2          # 2 so MCP servers in containers on this host can reach IMDS
    http_endpoint               = "enabled"
  }

  root_block_device {
    encrypted   = true
    kms_key_id  = aws_kms_key.data.arn
    volume_size = 16
    volume_type = "gp3"
    tags        = merge(local.tags, { Backup = "daily" })
  }

  user_data = templatefile("${path.module}/templates/decoy_user_data.sh.tftpl", {
    region      = var.region
    canary_ssm  = aws_ssm_parameter.canary.name
    decoy_home  = "/opt/triggerhunt-decoy/home"
    db_endpoint = var.enable_decoy_app ? aws_db_instance.decoy[0].address : ""
  })
  user_data_replace_on_change = true

  tags = {
    Name                              = "${local.name}-decoy-app"
    Backup                            = "daily"
    "triggerhunt:quarantine-on-alert" = "true"
  }
}

# ---------------------------------------------------------------- ALB + WAF

resource "aws_lb" "decoy" {
  #checkov:skip=CKV_AWS_150:Decoy stack is torn down after every run (safety rule)
  #checkov:skip=CKV_AWS_91:WAF logs capture requests; ALB access logs would need another bucket for little gain
  #checkov:skip=CKV2_AWS_20:Redirect is configured whenever acm_certificate_arn is set (dynamic default_action)
  #checkov:skip=CKV2_AWS_76:Log4j covered by AWSManagedRulesKnownBadInputsRuleSet on the attached ACL
  count                      = var.enable_decoy_app ? 1 : 0
  name                       = "${local.name}-decoy"
  load_balancer_type         = "application"
  subnets                    = aws_subnet.public[*].id
  security_groups            = [aws_security_group.alb.id]
  drop_invalid_header_fields = true
  enable_deletion_protection = false # torn down after every run
}

resource "aws_lb_target_group" "decoy" {
  #checkov:skip=CKV_AWS_378:ALB to instance traffic stays inside the VPC, between two locked-down security groups
  count    = var.enable_decoy_app ? 1 : 0
  name     = "${local.name}-decoy"
  port     = 8080
  protocol = "HTTP"
  vpc_id   = aws_vpc.main.id
  health_check {
    path    = "/health"
    matcher = "200"
  }
}

resource "aws_lb_target_group_attachment" "decoy" {
  count            = var.enable_decoy_app ? 1 : 0
  target_group_arn = aws_lb_target_group.decoy[0].arn
  target_id        = aws_instance.decoy[0].id
}

resource "aws_lb_listener" "http" {
  #checkov:skip=CKV_AWS_2:HTTP only when no certificate is configured, and only reachable from admin_cidr; redirects when one is
  #checkov:skip=CKV_AWS_103:Same as CKV_AWS_2
  count             = var.enable_decoy_app ? 1 : 0
  load_balancer_arn = aws_lb.decoy[0].arn
  port              = 80
  protocol          = "HTTP"
  dynamic "default_action" {
    for_each = var.acm_certificate_arn == "" ? [1] : []
    content {
      type             = "forward"
      target_group_arn = aws_lb_target_group.decoy[0].arn
    }
  }
  dynamic "default_action" { # with a certificate, plain HTTP only redirects
    for_each = var.acm_certificate_arn == "" ? [] : [1]
    content {
      type = "redirect"
      redirect {
        port        = "443"
        protocol    = "HTTPS"
        status_code = "HTTP_301"
      }
    }
  }
}

resource "aws_lb_listener" "https" {
  count             = var.enable_decoy_app && var.acm_certificate_arn != "" ? 1 : 0
  load_balancer_arn = aws_lb.decoy[0].arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.acm_certificate_arn
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.decoy[0].arn
  }
}

resource "aws_wafv2_web_acl" "decoy" {
  count = var.enable_decoy_app ? 1 : 0
  name  = "${local.name}-decoy"
  scope = "REGIONAL"
  default_action {
    allow {}
  }

  # KnownBadInputs includes the Log4Shell (CVE-2021-44228) signatures.
  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 10
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesCommonRuleSet"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      sampled_requests_enabled   = true
      metric_name                = "AWSManagedRulesCommonRuleSet"
    }
  }

  rule {
    name     = "AWSManagedRulesKnownBadInputsRuleSet"
    priority = 20
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      sampled_requests_enabled   = true
      metric_name                = "AWSManagedRulesKnownBadInputsRuleSet"
    }
  }

  rule {
    name     = "AWSManagedRulesAmazonIpReputationList"
    priority = 30
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesAmazonIpReputationList"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      sampled_requests_enabled   = true
      metric_name                = "AWSManagedRulesAmazonIpReputationList"
    }
  }

  rule {
    name     = "AWSManagedRulesSQLiRuleSet"
    priority = 40
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        vendor_name = "AWS"
        name        = "AWSManagedRulesSQLiRuleSet"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      sampled_requests_enabled   = true
      metric_name                = "AWSManagedRulesSQLiRuleSet"
    }
  }

  rule {
    name     = "rate-limit-per-ip"
    priority = 50
    action {
      block {}
    }
    statement {
      rate_based_statement {
        limit              = 300 # requests per 5 minutes per IP
        aggregate_key_type = "IP"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      sampled_requests_enabled   = true
      metric_name                = "rate-limit-per-ip"
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    sampled_requests_enabled   = true
    metric_name                = "${local.name}-decoy"
  }
}

resource "aws_cloudwatch_log_group" "waf" {
  #checkov:skip=CKV_AWS_338:30 days is enough for a lab; incidents are preserved in Object Lock
  count             = var.enable_decoy_app ? 1 : 0
  name              = "aws-waf-logs-${local.name}" # WAF requires the aws-waf-logs- prefix
  retention_in_days = 30
  kms_key_id        = aws_kms_key.logs.arn
}

resource "aws_wafv2_web_acl_logging_configuration" "decoy" {
  count                   = var.enable_decoy_app ? 1 : 0
  resource_arn            = aws_wafv2_web_acl.decoy[0].arn
  log_destination_configs = [aws_cloudwatch_log_group.waf[0].arn]
}

resource "aws_wafv2_web_acl_association" "decoy" {
  count        = var.enable_decoy_app ? 1 : 0
  resource_arn = aws_lb.decoy[0].arn
  web_acl_arn  = aws_wafv2_web_acl.decoy[0].arn
}

# ---------------------------------------------------------------- RDS

resource "aws_db_subnet_group" "decoy" {
  name       = "${local.name}-db"
  subnet_ids = aws_subnet.db[*].id
}

resource "aws_db_instance" "decoy" {
  #checkov:skip=CKV_AWS_293:Torn down after every run
  #checkov:skip=CKV_AWS_157:Single-AZ for cost; documented as a production gap
  #checkov:skip=CKV_AWS_353:Performance Insights not needed for a decoy
  #checkov:skip=CKV_AWS_118:Enhanced monitoring costs extra; CloudWatch basic metrics + postgres logs exported
  #checkov:skip=CKV2_AWS_30:Query logging needs a custom parameter group; out of scope for the decoy DB
  count                               = var.enable_decoy_app ? 1 : 0
  identifier                          = "${local.name}-decoy-db"
  engine                              = "postgres"
  engine_version                      = "16"
  instance_class                      = "db.t4g.micro"
  allocated_storage                   = 20
  storage_type                        = "gp3"
  storage_encrypted                   = true
  kms_key_id                          = aws_kms_key.data.arn
  db_name                             = "billing"
  username                            = "app_admin"
  manage_master_user_password         = true # password lives in Secrets Manager, never in code or state
  master_user_secret_kms_key_id       = aws_kms_key.data.arn
  iam_database_authentication_enabled = true
  db_subnet_group_name                = aws_db_subnet_group.decoy.name
  vpc_security_group_ids              = [aws_security_group.db.id]
  publicly_accessible                 = false
  multi_az                            = false # cost; production would use true
  backup_retention_period             = 1
  copy_tags_to_snapshot               = true
  auto_minor_version_upgrade          = true
  deletion_protection                 = false # torn down after every run
  skip_final_snapshot                 = true
  enabled_cloudwatch_logs_exports     = ["postgresql"]
  tags                                = { Backup = "daily" }
}
