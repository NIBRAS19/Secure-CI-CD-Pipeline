output "vpc_id" {
  description = "VPC identifier."
  value       = module.networking.vpc_id
}

output "public_subnet_ids" {
  description = "Public edge subnet IDs."
  value       = module.networking.public_subnet_ids
}

output "private_subnet_ids" {
  description = "Private application subnet IDs."
  value       = module.networking.private_subnet_ids
}

output "data_subnet_ids" {
  description = "Isolated data-tier subnet IDs."
  value       = module.networking.data_subnet_ids
}

output "data_bucket_id" {
  description = "KMS-encrypted primary data bucket ID."
  value       = module.storage.data_bucket_id
}

output "kms_key_arn" {
  description = "Customer-managed KMS key ARN."
  value       = module.storage.kms_key_arn
}

output "app_role_arn" {
  description = "ECS task application IAM role ARN."
  value       = module.iam.app_role_arn
}

output "permission_boundary_arn" {
  description = "Shared IAM permission boundary policy ARN."
  value       = module.guardrails.permission_boundary_arn
}

output "github_oidc_provider_arn" {
  description = "GitHub Actions OIDC identity provider ARN."
  value       = module.ecs_oidc.github_oidc_provider_arn
}

output "github_deploy_role_arn" {
  description = "Least-privilege AWS IAM role assumed by GitHub Actions via OIDC."
  value       = module.ecs_oidc.github_deploy_role_arn
}

output "ecr_repository_url" {
  description = "ECR repository URL for immutable application images."
  value       = module.ecs_oidc.ecr_repository_url
}

output "ecs_cluster_name" {
  description = "ECS Fargate cluster name."
  value       = module.ecs_oidc.ecs_cluster_name
}

output "ecs_service_name" {
  description = "ECS Fargate service name."
  value       = module.ecs_oidc.ecs_service_name
}

output "alb_dns_name" {
  description = "Application Load Balancer DNS name."
  value       = module.ecs_oidc.alb_dns_name
}

output "waf_web_acl_arn" {
  description = "AWS WAFv2 Regional Web ACL ARN protecting the ALB."
  value       = module.ecs_oidc.waf_web_acl_arn
}

output "db_endpoint" {
  description = "Private VPC endpoint for the Multi-AZ RDS PostgreSQL instance."
  value       = module.database.db_endpoint
}

output "api_key_secret_arn" {
  description = "KMS-encrypted Secrets Manager ARN containing the runtime API_KEY."
  value       = module.database.api_key_secret_arn
}
