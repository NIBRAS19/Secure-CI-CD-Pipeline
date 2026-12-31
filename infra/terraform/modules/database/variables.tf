variable "project_name" {
  description = "Short project identifier used in resource names and tags."
  type        = string
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)."
  type        = string
}

variable "data_subnet_ids" {
  description = "Isolated database subnet IDs for the RDS subnet group."
  type        = list(string)
}

variable "data_tier_sg_id" {
  description = "Security group ID permitting PostgreSQL ingress only from the app tier."
  type        = string
}

variable "kms_key_arn" {
  description = "Customer-managed KMS key ARN used to encrypt RDS storage, Performance Insights, and Secrets Manager secrets."
  type        = string
}

variable "permission_boundary_arn" {
  description = "IAM permissions boundary ARN attached to the RDS enhanced monitoring role."
  type        = string
}

variable "db_name" {
  description = "Initial PostgreSQL database name."
  type        = string
  default     = "taskdb"
}

variable "db_username" {
  description = "PostgreSQL master username."
  type        = string
  default     = "taskadmin"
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
  description = "Prevent accidental RDS instance deletion."
  type        = bool
  default     = true
}

variable "db_backup_retention_days" {
  description = "Automated RDS backup retention window in days."
  type        = number
  default     = 7
}
