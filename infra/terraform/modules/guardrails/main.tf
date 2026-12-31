########################################
# Permission boundary — caps every IAM role created by this stack (app,
# VPC Flow Logs, ECS execution, and GitHub OIDC deploy role) so no role
# can escalate its own privileges even if an inline policy is widened later.
########################################

data "aws_caller_identity" "current" {}

resource "aws_iam_policy" "permission_boundary" {
  #checkov:skip=CKV_AWS_355:Non-ARN AWS APIs (ecr:GetAuthorizationToken, ecs:RegisterTaskDefinition, ec2:Describe*) and IAM Deny guardrails require Resource "*" with explicit Conditions.
  #checkov:skip=CKV_AWS_356:AWS APIs without resource-level ARNs require Resource "*" inside the boundary alongside strict explicit IAM role policies.
  #checkov:skip=CKV_AWS_290:Non-resource-level ECS/ECR/Secrets boundary statements rely on region/service/prefix Conditions.
  name        = "${var.project_name}-${var.environment}-permission-boundary"
  description = "Maximum permissions boundary shared across all IAM roles in the stack."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowScopedS3"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:PutObject",
          "s3:ListBucket",
          "s3:GetBucketLocation"
        ]
        Resource = [
          "arn:aws:s3:::${var.project_name}-*",
          "arn:aws:s3:::${var.project_name}-*/*"
        ]
      },
      {
        Sid    = "AllowScopedKms"
        Effect = "Allow"
        Action = [
          "kms:Decrypt",
          "kms:Encrypt",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:DescribeKey"
        ]
        Resource = "arn:aws:kms:*:${data.aws_caller_identity.current.account_id}:key/*"
      },
      {
        Sid    = "AllowScopedSecretsManager"
        Effect = "Allow"
        Action = [
          "secretsmanager:GetSecretValue",
          "secretsmanager:DescribeSecret"
        ]
        Resource = "arn:aws:secretsmanager:*:${data.aws_caller_identity.current.account_id}:secret:${var.project_name}-*"
      },
      {
        Sid    = "AllowScopedLogs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents",
          "logs:DescribeLogGroups",
          "logs:DescribeLogStreams"
        ]
        Resource = [
          "arn:aws:logs:*:${data.aws_caller_identity.current.account_id}:log-group:/*/${var.project_name}-*:*",
          "arn:aws:logs:*:${data.aws_caller_identity.current.account_id}:log-group:RDSOSMetrics:*"
        ]
      },
      {
        Sid    = "AllowScopedEcr"
        Effect = "Allow"
        Action = [
          "ecr:BatchCheckLayerAvailability",
          "ecr:CompleteLayerUpload",
          "ecr:GetDownloadUrlForLayer",
          "ecr:BatchGetImage",
          "ecr:InitiateLayerUpload",
          "ecr:PutImage",
          "ecr:UploadLayerPart",
          "ecr:DescribeImages",
          "ecr:DescribeRepositories"
        ]
        Resource = "arn:aws:ecr:*:${data.aws_caller_identity.current.account_id}:repository/${var.project_name}-*"
      },
      {
        Sid      = "AllowEcrAuthToken"
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = "*" # AWS GetAuthorizationToken API only supports "*" resource scope.
      },
      {
        Sid    = "AllowScopedEcsClusterAndService"
        Effect = "Allow"
        Action = [
          "ecs:DescribeServices",
          "ecs:UpdateService",
          "ecs:ListTasks",
          "ecs:DescribeTasks"
        ]
        Resource = [
          "arn:aws:ecs:*:${data.aws_caller_identity.current.account_id}:cluster/${var.project_name}-*",
          "arn:aws:ecs:*:${data.aws_caller_identity.current.account_id}:service/${var.project_name}-*/*",
          "arn:aws:ecs:*:${data.aws_caller_identity.current.account_id}:task/${var.project_name}-*/*"
        ]
      },
      {
        Sid    = "AllowEcsTaskDefinitionRegistration"
        Effect = "Allow"
        Action = [
          "ecs:DescribeTaskDefinition",
          "ecs:RegisterTaskDefinition"
        ]
        Resource = "*" # ecs:RegisterTaskDefinition creates new immutable revisions and does not support resource-tag conditions.
      },
      {
        Sid    = "AllowEcsTaskDefinitionTagging"
        Effect = "Allow"
        Action = [
          "ecs:TagResource"
        ]
        Resource = "arn:aws:ecs:*:${data.aws_caller_identity.current.account_id}:task-definition/${var.project_name}-*:*"
      },
      {
        Sid      = "AllowPassRoleToEcsTasksOnly"
        Effect   = "Allow"
        Action   = ["iam:PassRole"]
        Resource = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/${var.project_name}-*"
        Condition = {
          StringEquals = { "iam:PassedToService" = "ecs-tasks.amazonaws.com" }
        }
      },
      {
        Sid      = "AllowReadOnlyEc2Describe"
        Effect   = "Allow"
        Action   = ["ec2:Describe*"]
        Resource = "*" # Read-only EC2 Describe* calls do not support resource-level ARNs.
      },
      {
        Sid      = "AllowScopedCloudwatchMetrics"
        Effect   = "Allow"
        Action   = ["cloudwatch:PutMetricData"]
        Resource = "*"
        Condition = {
          StringEquals = { "cloudwatch:namespace" = var.project_name }
        }
      },
      {
        Sid    = "DenyIAMEscalation"
        Effect = "Deny"
        Action = [
          "iam:CreateUser",
          "iam:CreateAccessKey",
          "iam:AttachUserPolicy",
          "iam:AttachRolePolicy",
          "iam:PutUserPolicy",
          "iam:PutRolePolicy",
          "iam:CreatePolicyVersion",
          "iam:DeleteUserPermissionsBoundary",
          "iam:DeleteRolePermissionsBoundary",
          "organizations:*"
        ]
        Resource = "*"
      }
    ]
  })
}
