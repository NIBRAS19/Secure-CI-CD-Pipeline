output "github_oidc_provider_arn" {
  description = "ARN of the GitHub Actions OIDC identity provider."
  value       = aws_iam_openid_connect_provider.github.arn
}

output "github_deploy_role_arn" {
  description = "ARN of the least-privilege IAM role assumed via GitHub OIDC."
  value       = aws_iam_role.github_deploy.arn
}

output "ecr_repository_url" {
  description = "URL of the KMS-encrypted, immutable ECR repository."
  value       = aws_ecr_repository.app.repository_url
}

output "ecs_cluster_name" {
  description = "ECS Fargate cluster name."
  value       = aws_ecs_cluster.app.name
}

output "ecs_service_name" {
  description = "ECS Fargate service name."
  value       = aws_ecs_service.app.name
}

output "alb_dns_name" {
  description = "DNS name of the Application Load Balancer."
  value       = aws_lb.app.dns_name
}

output "waf_web_acl_arn" {
  description = "ARN of the AWS WAFv2 Regional Web ACL protecting the ALB."
  value       = aws_wafv2_web_acl.app.arn
}
