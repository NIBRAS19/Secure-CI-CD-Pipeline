output "vpc_id" {
  description = "VPC identifier."
  value       = aws_vpc.this.id
}

output "public_subnet_ids" {
  description = "Public subnet IDs."
  value       = aws_subnet.public[*].id
}

output "private_subnet_ids" {
  description = "Private application subnet IDs."
  value       = aws_subnet.private[*].id
}

output "data_subnet_ids" {
  description = "Isolated data-tier subnet IDs."
  value       = aws_subnet.data[*].id
}

output "public_edge_sg_id" {
  description = "Public edge ALB security group ID."
  value       = aws_security_group.public_edge.id
}

output "app_tier_sg_id" {
  description = "Application tier ECS security group ID."
  value       = aws_security_group.app_tier.id
}

output "data_tier_sg_id" {
  description = "Data tier security group ID."
  value       = aws_security_group.data_tier.id
}
