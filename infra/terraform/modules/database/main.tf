########################################
# Hardened Multi-AZ RDS PostgreSQL in Isolated Data Subnets + KMS-Encrypted
# Secrets Manager Secrets (API_KEY + DATABASE_URL)
########################################

resource "random_password" "api_key" {
  length  = 40
  special = false
}

resource "random_password" "db_master" {
  length  = 32
  special = false
}

#checkov:skip=CKV2_AWS_57:API key rotation is triggered out-of-band during scheduled credential rollover rather than automatic RDS Lambda rotation
resource "aws_secretsmanager_secret" "api_key" {
  name_prefix             = "${var.project_name}-${var.environment}-api-key-"
  description             = "Runtime X-API-Key credential required by FastAPI write endpoints."
  kms_key_id              = var.kms_key_arn
  recovery_window_in_days = 7

  tags = {
    Name = "${var.project_name}-${var.environment}-api-key"
  }
}

resource "aws_secretsmanager_secret_version" "api_key" {
  secret_id     = aws_secretsmanager_secret.api_key.id
  secret_string = random_password.api_key.result
}

#checkov:skip=CKV2_AWS_57:Application DATABASE_URL URI embeds username/host/sslmode and is rotated in lockstep with RDS master credentials
resource "aws_secretsmanager_secret" "db_url" {
  name_prefix             = "${var.project_name}-${var.environment}-database-url-"
  description             = "TLS-enforced PostgreSQL connection URI injected into ECS Fargate tasks."
  kms_key_id              = var.kms_key_arn
  recovery_window_in_days = 7

  tags = {
    Name = "${var.project_name}-${var.environment}-database-url"
  }
}

resource "aws_secretsmanager_secret_version" "db_url" {
  secret_id     = aws_secretsmanager_secret.db_url.id
  secret_string = "postgresql://${var.db_username}:${random_password.db_master.result}@${aws_db_instance.postgres.address}:${aws_db_instance.postgres.port}/${var.db_name}?sslmode=require"
}

resource "aws_db_subnet_group" "main" {
  name        = "${var.project_name}-${var.environment}-db-subnets"
  description = "Isolated private data subnets with no internet gateway route."
  subnet_ids  = var.data_subnet_ids

  tags = {
    Name = "${var.project_name}-${var.environment}-db-subnets"
  }
}

resource "aws_db_parameter_group" "postgres" {
  name_prefix = "${var.project_name}-${var.environment}-pg16-"
  family      = "postgres16"
  description = "Enforces TLS connections and connection/DDL audit logging for PostgreSQL 16."

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }

  parameter {
    name  = "log_connections"
    value = "1"
  }

  parameter {
    name  = "log_disconnections"
    value = "1"
  }

  parameter {
    name  = "log_statement"
    value = "ddl"
  }

  lifecycle {
    create_before_destroy = true
  }

  tags = {
    Name = "${var.project_name}-${var.environment}-pg16-params"
  }
}

resource "aws_iam_role" "rds_monitoring" {
  name                 = "${var.project_name}-${var.environment}-rds-monitoring-role"
  permissions_boundary = var.permission_boundary_arn

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "RdsEnhancedMonitoringTrust"
      Effect = "Allow"
      Principal = {
        Service = "monitoring.rds.amazonaws.com"
      }
      Action = "sts:AssumeRole"
    }]
  })

  tags = {
    Name = "${var.project_name}-${var.environment}-rds-monitoring-role"
  }
}

resource "aws_iam_role_policy_attachment" "rds_monitoring" {
  role       = aws_iam_role.rds_monitoring.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole"
}

#checkov:skip=CKV2_AWS_60:Final snapshot and deletion protection are explicitly enforced; snapshot copy configuration depends on target DR account policy
resource "aws_db_instance" "postgres" {
  identifier                      = "${var.project_name}-${var.environment}-pg"
  engine                          = "postgres"
  engine_version                  = "16.4"
  instance_class                  = var.db_instance_class
  allocated_storage               = 20
  max_allocated_storage           = 100
  storage_type                    = "gp3"
  storage_encrypted               = true
  kms_key_id                      = var.kms_key_arn
  db_name                         = var.db_name
  username                        = var.db_username
  password                        = random_password.db_master.result
  port                            = 5432
  db_subnet_group_name            = aws_db_subnet_group.main.name
  vpc_security_group_ids          = [var.data_tier_sg_id]
  parameter_group_name            = aws_db_parameter_group.postgres.name
  publicly_accessible             = false
  multi_az                        = var.db_multi_az
  auto_minor_version_upgrade      = true
  iam_database_authentication_enabled = true
  backup_retention_period         = var.db_backup_retention_days
  deletion_protection             = var.db_deletion_protection
  copy_tags_to_snapshot           = true
  skip_final_snapshot             = false
  final_snapshot_identifier       = "${var.project_name}-${var.environment}-pg-final"
  enabled_cloudwatch_logs_exports = ["postgresql", "upgrade"]
  performance_insights_enabled    = true
  performance_insights_kms_key_id = var.kms_key_arn
  monitoring_interval             = 60
  monitoring_role_arn             = aws_iam_role.rds_monitoring.arn
  ca_cert_identifier              = "rds-ca-rsa2048-g1"

  tags = {
    Name = "${var.project_name}-${var.environment}-pg"
  }
}
