variable "project_name" {
  description = "Short project identifier for resource naming."
  type        = string
}

variable "environment" {
  description = "Environment name (dev, staging, prod)."
  type        = string
}

variable "vpc_cidr" {
  description = "VPC IPv4 CIDR block."
  type        = string
}

variable "az_count" {
  description = "Number of Availability Zones."
  type        = number
}

variable "app_port" {
  description = "Application container port exposed inside the VPC."
  type        = number
  default     = 8000
}

variable "allowed_ingress_cidrs" {
  description = "Allowed CIDR blocks for HTTPS 443 edge ingress."
  type        = list(string)
}

variable "enable_flow_logs" {
  description = "Enable VPC Flow Logs."
  type        = bool
  default     = true
}

variable "log_retention_days" {
  description = "Retention days for the VPC Flow Logs CloudWatch Log Group."
  type        = number
  default     = 365
}

variable "log_kms_key_arn" {
  description = "KMS CMK ARN used to encrypt VPC Flow Logs."
  type        = string
}

variable "permission_boundary_arn" {
  description = "Shared IAM permissions boundary ARN."
  type        = string
}
