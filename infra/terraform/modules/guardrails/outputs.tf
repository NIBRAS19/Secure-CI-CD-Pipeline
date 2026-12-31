output "permission_boundary_arn" {
  description = "ARN of the shared IAM permissions boundary policy."
  value       = aws_iam_policy.permission_boundary.arn
}
