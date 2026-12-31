variable "project_name" {
  description = "Short project identifier for IAM roles and policies."
  type        = string
}

variable "environment" {
  description = "Environment name (dev, staging, prod)."
  type        = string
}

variable "aws_region" {
  description = "AWS region used to scope CloudWatch Log Group ARN."
  type        = string
}

variable "data_bucket_arn" {
  description = "Exact S3 data bucket ARN from the storage module."
  type        = string
}

variable "kms_key_arn" {
  description = "Exact KMS CMK ARN from the storage module."
  type        = string
}

variable "permission_boundary_arn" {
  description = "Shared IAM permissions boundary ARN from modules/guardrails."
  type        = string
}
