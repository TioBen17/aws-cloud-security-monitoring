
terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

# Create an SNS topic for security alerts
resource "aws_sns_topic" "security_alerts" {
  name = "security-alerts"
}

# Subscribe your email address to receive alerts
resource "aws_sns_topic_subscription" "email_alert" {
  topic_arn = aws_sns_topic.security_alerts.arn
  protocol  = "email"
  endpoint  = var.notification_email
}

# Enable Amazon GuardDuty
resource "aws_guardduty_detector" "security_detector" {
  enable = true
}

# Detect GuardDuty findings through EventBridge
resource "aws_cloudwatch_event_rule" "guardduty_findings" {
  name        = "guardduty-security-findings"
  description = "Detect new GuardDuty security findings"

  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
  })
}

# Allow EventBridge to publish messages to SNS
data "aws_iam_policy_document" "sns_policy" {
  statement {
    sid    = "AllowEventBridgePublish"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }

    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.security_alerts.arn]

    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.guardduty_findings.arn]
    }
  }
}

# Attach the permissions to the SNS topic
resource "aws_sns_topic_policy" "security_alert_policy" {
  arn    = aws_sns_topic.security_alerts.arn
  policy = data.aws_iam_policy_document.sns_policy.json
}

# Send GuardDuty findings to the SNS topic
resource "aws_cloudwatch_event_target" "send_alert" {
  rule      = aws_cloudwatch_event_rule.guardduty_findings.name
  target_id = "send-security-alert"
  arn       = aws_sns_topic.security_alerts.arn

  depends_on = [
    aws_sns_topic_policy.security_alert_policy
  ]
}
