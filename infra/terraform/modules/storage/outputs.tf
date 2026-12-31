output "kms_key_arn" {
  description = "Customer-managed KMS key ARN."
  value       = aws_kms_key.data.arn
}

output "kms_key_id" {
  description = "Customer-managed KMS key ID."
  value       = aws_kms_key.data.key_id
}

output "data_bucket_id" {
  description = "Primary encrypted S3 data bucket ID."
  value       = aws_s3_bucket.data.id
}

output "data_bucket_arn" {
  description = "Primary encrypted S3 data bucket ARN."
  value       = aws_s3_bucket.data.arn
}

output "access_logs_bucket_id" {
  description = "S3 access-logs bucket ID."
  value       = aws_s3_bucket.access_logs.id
}
