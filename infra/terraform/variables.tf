variable "aws_region" {
  description = "AWS region to deploy infrastructure into."
  type        = string
  default     = "us-east-1"
}

variable "project_name" {
  description = "Short project identifier used in resource names and tags."
  type        = string
  default     = "secure-cicd"
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)."
  type        = string
  default     = "prod"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: dev, staging, prod."
  }
}

variable "github_repository" {
  description = "GitHub repository slug (owner/repo) trusted for AWS OIDC federation."
  type        = string
  default     = "NIBRAS19/secure-ci-cd-pipeline"
}

variable "deploy_branch" {
  description = "Git branch permitted to assume the GitHub OIDC deploy role."
  type        = string
  default     = "main"
}

variable "vpc_cidr" {
  description = "CIDR block for the three-tier segmented VPC."
  type        = string
  default     = "10.20.0.0/16"
}

variable "az_count" {
  description = "Number of Availability Zones for high availability across tiers."
  type        = number
  default     = 2

  validation {
    condition     = var.az_count >= 2
    error_message = "az_count must be at least 2 for multi-AZ resilience."
  }
}

variable "allowed_ingress_cidrs" {
  description = "Explicit CIDR ranges allowed to reach the public ALB on HTTPS 443. Must never contain 0.0.0.0/0."
  type        = list(string)

  validation {
    condition     = length(var.allowed_ingress_cidrs) > 0 && !contains(var.allowed_ingress_cidrs, "0.0.0.0/0")
    error_message = "allowed_ingress_cidrs must be non-empty and must not contain 0.0.0.0/0."
  }
}

variable "app_port" {
  description = "Container and target group port exposed by the FastAPI service inside the VPC."
  type        = number
  default     = 8000
}

variable "acm_certificate_arn" {
  description = "ACM certificate ARN attached to the ALB HTTPS 443 listener."
  type        = string

  validation {
    condition     = can(regex("^arn:aws:acm:[a-z0-9-]+:[0-9]{12}:certificate/.+$", var.acm_certificate_arn))
    error_message = "acm_certificate_arn must be a valid AWS ACM certificate ARN."
  }
}

variable "log_retention_days" {
  description = "CloudWatch and S3 access log retention period in days (defaults to 365 for compliance)."
  type        = number
  default     = 365
}

variable "kms_deletion_window_days" {
  description = "Waiting period in days before a disabled KMS CMK is deleted."
  type        = number
  default     = 30
}

variable "enable_flow_logs" {
  description = "Enable VPC Flow Logs encrypted with the KMS CMK."
  type        = bool
  default     = true
}

variable "desired_count" {
  description = "Desired number of ECS Fargate tasks."
  type        = number
  default     = 2
}

variable "task_cpu" {
  description = "Fargate CPU units for the application task."
  type        = string
  default     = "256"
}

variable "task_memory" {
  description = "Fargate memory (MiB) for the application task."
  type        = string
  default     = "512"
}

variable "db_instance_class" {
  description = "RDS PostgreSQL instance class."
  type        = string
  default     = "db.t4g.micro"
}

variable "db_multi_az" {
  description = "Deploy RDS PostgreSQL across multiple Availability Zones."
  type        = bool
  default     = true
}

variable "db_deletion_protection" {
  description = "Protect the RDS PostgreSQL instance against accidental deletion."
  type        = bool
  default     = true
}

variable "db_backup_retention_days" {
  description = "Automated RDS PostgreSQL backup retention period in days."
  type        = number
  default     = 7
}
