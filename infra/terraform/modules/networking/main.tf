########################################
# Three-Tier Segmented VPC (Public Edge / Private App / Isolated Data)
########################################

resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = "${var.project_name}-${var.environment}-vpc"
  }
}

data "aws_availability_zones" "available" {
  state = "available"
}

########################################
# Subnets
########################################

resource "aws_subnet" "public" {
  count                   = var.az_count
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 4, count.index)
  availability_zone       = data.aws_availability_zones.available.names[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.project_name}-${var.environment}-public-${count.index}"
    Tier = "public"
  }
}

resource "aws_subnet" "private" {
  count                   = var.az_count
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 4, count.index + var.az_count)
  availability_zone       = data.aws_availability_zones.available.names[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.project_name}-${var.environment}-private-${count.index}"
    Tier = "private"
  }
}

resource "aws_subnet" "data" {
  count                   = var.az_count
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 4, count.index + (2 * var.az_count))
  availability_zone       = data.aws_availability_zones.available.names[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.project_name}-${var.environment}-data-${count.index}"
    Tier = "data"
  }
}

########################################
# Internet & NAT Gateways
########################################

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id

  tags = { Name = "${var.project_name}-${var.environment}-igw" }
}

resource "aws_eip" "nat" {
  count  = var.environment == "prod" ? var.az_count : 1
  domain = "vpc"

  tags = { Name = "${var.project_name}-${var.environment}-nat-eip-${count.index}" }
}

resource "aws_nat_gateway" "this" {
  count         = var.environment == "prod" ? var.az_count : 1
  allocation_id = aws_eip.nat[count.index].id
  subnet_id     = aws_subnet.public[count.index].id

  tags = { Name = "${var.project_name}-${var.environment}-nat-${count.index}" }

  depends_on = [aws_internet_gateway.this]
}

########################################
# Route Tables (data tier has zero internet routes)
########################################

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }

  tags = { Name = "${var.project_name}-${var.environment}-public-rt" }
}

resource "aws_route_table_association" "public" {
  count          = var.az_count
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table" "private" {
  count  = var.az_count
  vpc_id = aws_vpc.this.id

  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = var.environment == "prod" ? aws_nat_gateway.this[count.index].id : aws_nat_gateway.this[0].id
  }

  tags = { Name = "${var.project_name}-${var.environment}-private-rt-${count.index}" }
}

resource "aws_route_table_association" "private" {
  count          = var.az_count
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private[count.index].id
}

resource "aws_route_table" "data" {
  vpc_id = aws_vpc.this.id

  tags = { Name = "${var.project_name}-${var.environment}-data-rt" }
}

resource "aws_route_table_association" "data" {
  count          = var.az_count
  subnet_id      = aws_subnet.data[count.index].id
  route_table_id = aws_route_table.data.id
}

########################################
# Security Groups
########################################

resource "aws_security_group" "public_edge" {
  name_prefix = "${var.project_name}-${var.environment}-public-edge-"
  description = "Edge ALB security group accepting HTTPS 443 from explicitly allowed CIDRs only."
  vpc_id      = aws_vpc.this.id

  tags = { Name = "${var.project_name}-${var.environment}-public-edge-sg" }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_security_group_rule" "public_edge_https_in" {
  type              = "ingress"
  security_group_id = aws_security_group.public_edge.id
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = var.allowed_ingress_cidrs
  description       = "HTTPS ingress from allowed CIDR ranges only"
}

resource "aws_security_group_rule" "public_edge_egress_app" {
  type                     = "egress"
  security_group_id        = aws_security_group.public_edge.id
  from_port                = var.app_port
  to_port                  = var.app_port
  protocol                 = "tcp"
  source_security_group_id = aws_security_group.app_tier.id
  description              = "Forward traffic solely to app-tier ECS tasks on application port"
}

resource "aws_security_group" "app_tier" {
  name_prefix = "${var.project_name}-${var.environment}-app-tier-"
  description = "ECS application tier SG. Accepts traffic only from public_edge ALB SG."
  vpc_id      = aws_vpc.this.id

  tags = { Name = "${var.project_name}-${var.environment}-app-tier-sg" }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_security_group_rule" "app_tier_from_edge" {
  type                     = "ingress"
  security_group_id        = aws_security_group.app_tier.id
  from_port                = var.app_port
  to_port                  = var.app_port
  protocol                 = "tcp"
  source_security_group_id = aws_security_group.public_edge.id
  description              = "Allow inbound app traffic strictly from the ALB edge SG"
}

resource "aws_security_group_rule" "app_tier_to_data" {
  type                     = "egress"
  security_group_id        = aws_security_group.app_tier.id
  from_port                = 5432
  to_port                  = 5432
  protocol                 = "tcp"
  source_security_group_id = aws_security_group.data_tier.id
  description              = "Allow Postgres connections from app tier to isolated data tier"
}

resource "aws_security_group_rule" "app_tier_https_egress" {
  type              = "egress"
  security_group_id = aws_security_group.app_tier.id
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  description       = "Outbound HTTPS for ECR image pulls, CloudWatch Logs, and AWS APIs via NAT"
}

resource "aws_security_group" "data_tier" {
  name_prefix = "${var.project_name}-${var.environment}-data-tier-"
  description = "Isolated data tier SG. Ingress only from app tier on 5432; zero egress."
  vpc_id      = aws_vpc.this.id

  tags = { Name = "${var.project_name}-${var.environment}-data-tier-sg" }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_security_group_rule" "data_tier_from_app" {
  type                     = "ingress"
  security_group_id        = aws_security_group.data_tier.id
  from_port                = 5432
  to_port                  = 5432
  protocol                 = "tcp"
  source_security_group_id = aws_security_group.app_tier.id
  description              = "Allow Postgres ingress solely from app_tier SG"
}

resource "aws_default_security_group" "this" {
  vpc_id = aws_vpc.this.id

  tags = { Name = "${var.project_name}-${var.environment}-default-sg-locked" }
}

########################################
# Data-Tier Network ACL
########################################

resource "aws_network_acl" "data" {
  vpc_id     = aws_vpc.this.id
  subnet_ids = aws_subnet.data[*].id

  tags = { Name = "${var.project_name}-${var.environment}-data-nacl" }
}

resource "aws_network_acl_rule" "data_in_from_app_subnets" {
  count          = var.az_count
  network_acl_id = aws_network_acl.data.id
  rule_number    = 100 + count.index
  egress         = false
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = aws_subnet.private[count.index].cidr_block
  from_port      = 5432
  to_port        = 5432
}

resource "aws_network_acl_rule" "data_out_ephemeral_to_app" {
  count          = var.az_count
  network_acl_id = aws_network_acl.data.id
  rule_number    = 100 + count.index
  egress         = true
  protocol       = "tcp"
  rule_action    = "allow"
  cidr_block     = aws_subnet.private[count.index].cidr_block
  from_port      = 1024
  to_port        = 65535
}

########################################
# KMS-Encrypted VPC Flow Logs
########################################

resource "aws_cloudwatch_log_group" "flow_logs" {
  count             = var.enable_flow_logs ? 1 : 0
  name              = "/vpc/flow-logs/${var.project_name}-${var.environment}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.log_kms_key_arn
}

resource "aws_iam_role" "flow_logs" {
  count                = var.enable_flow_logs ? 1 : 0
  name                 = "${var.project_name}-${var.environment}-vpc-flow-logs-role"
  permissions_boundary = var.permission_boundary_arn

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "vpc-flow-logs.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "flow_logs" {
  count = var.enable_flow_logs ? 1 : 0
  name  = "${var.project_name}-${var.environment}-vpc-flow-logs-policy"
  role  = aws_iam_role.flow_logs[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Action = [
        "logs:CreateLogStream",
        "logs:PutLogEvents",
        "logs:DescribeLogGroups",
        "logs:DescribeLogStreams"
      ]
      Resource = "${aws_cloudwatch_log_group.flow_logs[0].arn}:*"
    }]
  })
}

resource "aws_flow_log" "this" {
  count                = var.enable_flow_logs ? 1 : 0
  iam_role_arn         = aws_iam_role.flow_logs[0].arn
  log_destination      = aws_cloudwatch_log_group.flow_logs[0].arn
  log_destination_type = "cloud-watch-logs"
  traffic_type         = "ALL"
  vpc_id               = aws_vpc.this.id
}
