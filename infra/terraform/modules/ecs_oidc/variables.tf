variable "project_name" {
  description = "Short project identifier for resource naming."
  type        = string
}

variable "environment" {
  description = "Environment name (dev, staging, prod)."
  type        = string
}

variable "aws_region" {
  description = "AWS region for CloudWatch Logs and deploy scoping."
  type        = string
}

variable "github_repository" {
  description = "GitHub repository slug (owner/repo) trusted by OIDC."
  type        = string
}

variable "deploy_branch" {
  description = "Git branch name trusted by the OIDC assume-role policy."
  type        = string
}

variable "permission_boundary_arn" {
  description = "Shared IAM permissions boundary policy ARN."
  type        = string
}

variable "kms_key_arn" {
  description = "Customer-managed KMS key ARN for ECR and CloudWatch Logs."
  type        = string
}

variable "access_logs_bucket_id" {
  description = "S3 access-logs bucket ID for ALB access logging."
  type        = string
}

variable "app_role_arn" {
  description = "Application ECS task role ARN."
  type        = string
}

variable "vpc_id" {
  description = "VPC identifier."
  type        = string
}

variable "public_subnet_ids" {
  description = "Public subnet IDs for the Application Load Balancer."
  type        = list(string)
}

variable "private_subnet_ids" {
  description = "Private subnet IDs for ECS Fargate tasks."
  type        = list(string)
}

variable "public_edge_sg_id" {
  description = "Security group ID attached to the public ALB."
  type        = string
}

variable "app_tier_sg_id" {
  description = "Security group ID attached to ECS Fargate tasks."
  type        = string
}

variable "acm_certificate_arn" {
  description = "ACM certificate ARN for ALB HTTPS 443 termination."
  type        = string
}

variable "app_port" {
  description = "Container port exposed by the FastAPI application."
  type        = number
  default     = 8000
}

variable "log_retention_days" {
  description = "Retention days for ECS CloudWatch logs."
  type        = number
  default     = 365
}

variable "desired_count" {
  description = "Desired number of ECS Fargate tasks."
  type        = number
  default     = 2
}

variable "task_cpu" {
  description = "Fargate CPU units."
  type        = string
  default     = "256"
}

variable "task_memory" {
  description = "Fargate memory in MiB."
  type        = string
  default     = "512"
}

variable "api_key_secret_arn" {
  description = "Secrets Manager ARN storing the runtime API_KEY value."
  type        = string
}

variable "db_url_secret_arn" {
  description = "Secrets Manager ARN storing the TLS PostgreSQL DATABASE_URL."
  type        = string
}
