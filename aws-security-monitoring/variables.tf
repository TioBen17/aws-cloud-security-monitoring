variable "aws_region" {
  description = "AWS region for the project"
  type        = string
  default     = "eu-west-2"
}

variable "notification_email" {
  description = "Email address receiving security alerts"
  type        = string
}
