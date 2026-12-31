terraform {
  required_version = ">= 1.6.0"
}

module "secure_platform" {
  source = "../../"

  aws_region        = "us-east-1"
  project_name      = "secure-cicd"
  environment       = "prod"
  github_repository = "NIBRAS19/secure-ci-cd-pipeline"
  deploy_branch     = "main"

  vpc_cidr = "10.30.0.0/16"
  az_count = 2

  # Replace with your organization's WAF/CDN/VPN CIDR blocks (never 0.0.0.0/0).
  allowed_ingress_cidrs = ["203.0.113.0/24"]

  # Replace with your real ACM certificate ARN before terraform apply.
  acm_certificate_arn = "arn:aws:acm:us-east-1:123456789012:certificate/00000000-0000-0000-0000-000000000000"

  enable_flow_logs   = true
  log_retention_days = 365
  desired_count      = 2
}

output "github_deploy_role_arn" {
  description = "Set as AWS_DEPLOY_ROLE_ARN in GitHub Actions repository secrets."
  value       = module.secure_platform.github_deploy_role_arn
}

output "ecr_repository_url" {
  description = "Immutable ECR repository URL."
  value       = module.secure_platform.ecr_repository_url
}

output "ecs_cluster_name" {
  description = "ECS Fargate cluster name."
  value       = module.secure_platform.ecs_cluster_name
}

output "ecs_service_name" {
  description = "ECS Fargate service name."
  value       = module.secure_platform.ecs_service_name
}

output "alb_dns_name" {
  description = "HTTPS ALB DNS endpoint."
  value       = module.secure_platform.alb_dns_name
}

output "waf_web_acl_arn" {
  description = "AWS WAFv2 Web ACL protecting the ALB."
  value       = module.secure_platform.waf_web_acl_arn
}

output "db_endpoint" {
  description = "Private RDS PostgreSQL endpoint."
  value       = module.secure_platform.db_endpoint
}
