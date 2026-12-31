module "guardrails" {
  source = "./modules/guardrails"

  project_name = var.project_name
  environment  = var.environment
}

module "storage" {
  source = "./modules/storage"

  project_name             = var.project_name
  environment              = var.environment
  aws_region               = var.aws_region
  kms_deletion_window_days = var.kms_deletion_window_days
  log_retention_days       = var.log_retention_days
}

module "networking" {
  source = "./modules/networking"

  project_name            = var.project_name
  environment             = var.environment
  vpc_cidr                = var.vpc_cidr
  az_count                = var.az_count
  app_port                = var.app_port
  allowed_ingress_cidrs   = var.allowed_ingress_cidrs
  enable_flow_logs        = var.enable_flow_logs
  log_retention_days      = var.log_retention_days
  log_kms_key_arn         = module.storage.kms_key_arn
  permission_boundary_arn = module.guardrails.permission_boundary_arn
}

module "iam" {
  source = "./modules/iam"

  project_name            = var.project_name
  environment             = var.environment
  aws_region              = var.aws_region
  data_bucket_arn         = module.storage.data_bucket_arn
  kms_key_arn             = module.storage.kms_key_arn
  permission_boundary_arn = module.guardrails.permission_boundary_arn
}

module "database" {
  source = "./modules/database"

  project_name             = var.project_name
  environment              = var.environment
  data_subnet_ids          = module.networking.data_subnet_ids
  data_tier_sg_id          = module.networking.data_tier_sg_id
  kms_key_arn              = module.storage.kms_key_arn
  permission_boundary_arn  = module.guardrails.permission_boundary_arn
  db_instance_class        = var.db_instance_class
  db_multi_az              = var.db_multi_az
  db_deletion_protection   = var.db_deletion_protection
  db_backup_retention_days = var.db_backup_retention_days
}

module "ecs_oidc" {
  source = "./modules/ecs_oidc"

  project_name            = var.project_name
  environment             = var.environment
  aws_region              = var.aws_region
  github_repository       = var.github_repository
  deploy_branch           = var.deploy_branch
  permission_boundary_arn = module.guardrails.permission_boundary_arn
  kms_key_arn             = module.storage.kms_key_arn
  access_logs_bucket_id   = module.storage.access_logs_bucket_id
  app_role_arn            = module.iam.app_role_arn
  api_key_secret_arn      = module.database.api_key_secret_arn
  db_url_secret_arn       = module.database.db_url_secret_arn
  vpc_id                  = module.networking.vpc_id
  public_subnet_ids       = module.networking.public_subnet_ids
  private_subnet_ids      = module.networking.private_subnet_ids
  public_edge_sg_id       = module.networking.public_edge_sg_id
  app_tier_sg_id          = module.networking.app_tier_sg_id
  acm_certificate_arn     = var.acm_certificate_arn
  app_port                = var.app_port
  log_retention_days      = var.log_retention_days
  desired_count           = var.desired_count
  task_cpu                = var.task_cpu
  task_memory             = var.task_memory
}
