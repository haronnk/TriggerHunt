# Detection -> response wiring (syllabus CS Unit IV: SOAR-style automation).
#   Path A: EventBridge rule on CloudTrail API events made with the canary key.
#   Path B: CloudWatch Logs subscription on the CloudTrail log group. Also catches read-only
#           calls (e.g. sts:GetCallerIdentity, an attacker's usual first move), which
#           EventBridge does not deliver by default.
#   GuardDuty high-severity findings go to the same Lambda, which only alerts on them.

resource "aws_sns_topic" "alerts" {
  name              = "${local.name}-alerts"
  kms_master_key_id = aws_kms_key.data.arn
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_event_rule" "canary" {
  name        = "${local.name}-canary-key-used"
  description = "Any API call made with the canary access key"
  event_pattern = jsonencode({
    "detail-type" = ["AWS API Call via CloudTrail", "AWS Console Sign In via CloudTrail"]
    detail        = { userIdentity = { accessKeyId = [aws_iam_access_key.canary.id] } }
  })
}

resource "aws_cloudwatch_event_target" "canary" {
  rule = aws_cloudwatch_event_rule.canary.name
  arn  = aws_lambda_function.containment.arn
}

resource "aws_lambda_permission" "eventbridge_canary" {
  statement_id  = "AllowEventBridgeCanary"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.containment.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.canary.arn
}

resource "aws_cloudwatch_log_subscription_filter" "canary" {
  name            = "${local.name}-canary-key-used"
  log_group_name  = aws_cloudwatch_log_group.trail.name
  filter_pattern  = "{ $.userIdentity.accessKeyId = \"${aws_iam_access_key.canary.id}\" }"
  destination_arn = aws_lambda_function.containment.arn
  depends_on      = [aws_lambda_permission.logs_canary]
}

resource "aws_lambda_permission" "logs_canary" {
  statement_id  = "AllowCloudWatchLogsCanary"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.containment.function_name
  principal     = "logs.amazonaws.com"
  source_arn    = "${aws_cloudwatch_log_group.trail.arn}:*"
}

resource "aws_cloudwatch_event_rule" "guardduty" {
  count       = var.enable_guardduty ? 1 : 0
  name        = "${local.name}-guardduty-high"
  description = "GuardDuty findings with severity >= 7"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail        = { severity = [{ numeric = [">=", 7] }] }
  })
}

resource "aws_cloudwatch_event_target" "guardduty" {
  count = var.enable_guardduty ? 1 : 0
  rule  = aws_cloudwatch_event_rule.guardduty[0].name
  arn   = aws_lambda_function.containment.arn
}

resource "aws_lambda_permission" "guardduty" {
  count         = var.enable_guardduty ? 1 : 0
  statement_id  = "AllowEventBridgeGuardDuty"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.containment.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.guardduty[0].arn
}

resource "aws_guardduty_detector" "main" {
  #checkov:skip=CKV2_AWS_3:Single account, single region lab; no AWS Organization
  count  = var.enable_guardduty ? 1 : 0
  enable = true
}
