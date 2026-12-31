variable "project_name" {
  description = "Short project identifier used in S3 and KMS resource names."
  type        = string
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)."
  type        = string
}

variable "aws_region" {
  description = "AWS region for KMS service principal scoping."
  type        = string
}

variable "kms_deletion_window_days" {
  description = "Waiting period in days before a disabled KMS key is deleted."
  type        = number
  default     = 30
}

variable "log_retention_days" {
  description = "Retention period in days for expired access log objects."
  type        = number
  default     = 365
}
