terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }

  # Remote state intentionally commented so static validation and examples run
  # without pre-existing bootstrap buckets. Enable with a KMS-encrypted S3 bucket
  # and DynamoDB lock table for production state management.
  # backend "s3" {
  #   bucket         = "REPLACE-WITH-YOUR-TF-STATE-BUCKET"
  #   key            = "secure-ci-cd-pipeline/terraform.tfstate"
  #   region         = "us-east-1"
  #   encrypt        = true
  #   dynamodb_table = "REPLACE-WITH-YOUR-LOCK-TABLE"
  # }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = var.project_name
      Environment = var.environment
      ManagedBy   = "terraform"
      Repository  = var.github_repository
    }
  }
}
