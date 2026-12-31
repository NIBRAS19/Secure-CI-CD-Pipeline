output "api_key_secret_arn" {
  description = "ARN of the KMS-encrypted Secrets Manager secret storing API_KEY."
  value       = aws_secretsmanager_secret.api_key.arn
}

output "db_url_secret_arn" {
  description = "ARN of the KMS-encrypted Secrets Manager secret storing DATABASE_URL."
  value       = aws_secretsmanager_secret.db_url.arn
}

output "db_endpoint" {
  description = "Private VPC endpoint for the Multi-AZ RDS PostgreSQL instance."
  value       = aws_db_instance.postgres.endpoint
}
