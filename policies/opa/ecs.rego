package terraform.security.ecs

import future.keywords.in
import future.keywords.contains
import future.keywords.if
import data.terraform.lib

# Assert hardened ECS Fargate, ECR, ALB, and CloudWatch logging invariants
# across both Terraform HCL2 and Plan JSON.

deny contains msg if {
	some name, repo in lib.resources_of_type("aws_ecr_repository")
	repo.image_tag_mutability != "IMMUTABLE"
	msg := sprintf("ECR repository '%s' must enforce IMMUTABLE image tags", [name])
}

deny contains msg if {
	some name, repo in lib.resources_of_type("aws_ecr_repository")
	not has_scan_on_push(repo)
	msg := sprintf("ECR repository '%s' must enable scan_on_push = true", [name])
}

has_scan_on_push(repo) if {
	some cfg in lib.as_array(repo.image_scanning_configuration)
	cfg.scan_on_push == true
}

deny contains msg if {
	some name, repo in lib.resources_of_type("aws_ecr_repository")
	not has_encryption(repo)
	msg := sprintf("ECR repository '%s' must configure KMS or AES256 encryption", [name])
}

has_encryption(repo) if {
	some cfg in lib.as_array(repo.encryption_configuration)
	cfg.encryption_type in {"KMS", "AES256"}
}

deny contains msg if {
	some name, cluster in lib.resources_of_type("aws_ecs_cluster")
	not container_insights_enabled(cluster)
	msg := sprintf("ECS cluster '%s' must enable containerInsights", [name])
}

container_insights_enabled(cluster) if {
	some s in lib.as_array(cluster.setting)
	s.name == "containerInsights"
	s.value == "enabled"
}

deny contains msg if {
	some name, svc in lib.resources_of_type("aws_ecs_service")
	some net in lib.as_array(svc.network_configuration)
	net.assign_public_ip == true
	msg := sprintf("ECS service '%s' must not assign public IPs to Fargate tasks", [name])
}

deny contains msg if {
	some name, td in lib.resources_of_type("aws_ecs_task_definition")
	td.network_mode != "awsvpc"
	msg := sprintf("ECS task definition '%s' must use network_mode = awsvpc", [name])
}

deny contains msg if {
	some name, td in lib.resources_of_type("aws_ecs_task_definition")
	not td.execution_role_arn
	msg := sprintf("ECS task definition '%s' must define execution_role_arn", [name])
}

deny contains msg if {
	some name, td in lib.resources_of_type("aws_ecs_task_definition")
	not td.task_role_arn
	msg := sprintf("ECS task definition '%s' must define task_role_arn", [name])
}

# JSON container_definitions checks
deny contains msg if {
	some name, td in lib.resources_of_type("aws_ecs_task_definition")
	lib.is_json_array(td.container_definitions)
	containers := json.unmarshal(td.container_definitions)
	some c in containers
	c.privileged == true
	msg := sprintf("ECS container '%s' in '%s' must not run privileged", [c.name, name])
}

deny contains msg if {
	some name, td in lib.resources_of_type("aws_ecs_task_definition")
	lib.is_json_array(td.container_definitions)
	containers := json.unmarshal(td.container_definitions)
	some c in containers
	c.readonlyRootFilesystem != true
	msg := sprintf("ECS container '%s' in '%s' must enforce readonlyRootFilesystem = true", [c.name, name])
}

deny contains msg if {
	some name, td in lib.resources_of_type("aws_ecs_task_definition")
	lib.is_json_array(td.container_definitions)
	containers := json.unmarshal(td.container_definitions)
	some c in containers
	not ("ALL" in c.linuxParameters.capabilities.drop)
	msg := sprintf("ECS container '%s' in '%s' must drop ALL Linux capabilities", [c.name, name])
}

deny contains msg if {
	some name, td in lib.resources_of_type("aws_ecs_task_definition")
	lib.is_json_array(td.container_definitions)
	containers := json.unmarshal(td.container_definitions)
	some c in containers
	not regex.match(`^[1-9][0-9]*:[1-9][0-9]*$`, c.user)
	msg := sprintf("ECS container '%s' in '%s' must run as an explicit non-root UID:GID", [c.name, name])
}

# HCL2 jsonencode() container_definitions checks
deny contains msg if {
	some name, td in lib.resources_of_type("aws_ecs_task_definition")
	is_string(td.container_definitions)
	not lib.is_json_array(td.container_definitions)
	regex.match(`privileged\s*=\s*true`, td.container_definitions)
	msg := sprintf("ECS task definition '%s' must not set privileged = true in container_definitions", [name])
}

deny contains msg if {
	some name, td in lib.resources_of_type("aws_ecs_task_definition")
	is_string(td.container_definitions)
	not lib.is_json_array(td.container_definitions)
	not regex.match(`readonlyRootFilesystem\s*=\s*true`, td.container_definitions)
	msg := sprintf("ECS task definition '%s' must enforce readonlyRootFilesystem = true", [name])
}

deny contains msg if {
	some name, td in lib.resources_of_type("aws_ecs_task_definition")
	is_string(td.container_definitions)
	not lib.is_json_array(td.container_definitions)
	not regex.match(`drop\s*=\s*\[\s*"ALL"\s*\]`, td.container_definitions)
	msg := sprintf("ECS task definition '%s' must drop ALL Linux capabilities", [name])
}

deny contains msg if {
	some name, td in lib.resources_of_type("aws_ecs_task_definition")
	is_string(td.container_definitions)
	not lib.is_json_array(td.container_definitions)
	not regex.match(`user\s*=\s*"[1-9][0-9]*:[1-9][0-9]*"`, td.container_definitions)
	msg := sprintf("ECS task definition '%s' must set an explicit non-root user UID:GID", [name])
}

deny contains msg if {
	some name, lg in lib.resources_of_type("aws_cloudwatch_log_group")
	not lg.kms_key_id
	msg := sprintf("CloudWatch log group '%s' must specify kms_key_id encryption", [name])
}

deny contains msg if {
	some name, lb in lib.resources_of_type("aws_lb")
	lb.drop_invalid_header_fields != true
	msg := sprintf("Application Load Balancer '%s' must enable drop_invalid_header_fields = true", [name])
}

deny contains msg if {
	some name, listener in lib.resources_of_type("aws_lb_listener")
	listener.protocol == "HTTP"
	msg := sprintf("ALB listener '%s' must not serve unencrypted HTTP traffic", [name])
}
