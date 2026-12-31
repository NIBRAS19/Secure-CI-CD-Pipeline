output "app_role_arn" {
  description = "Application ECS task role ARN."
  value       = aws_iam_role.app.arn
}

output "require_mfa_policy_arn" {
  description = "Human MFA enforcement IAM policy ARN."
  value       = aws_iam_policy.require_mfa.arn
}
