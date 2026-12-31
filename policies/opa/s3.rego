package terraform.security.s3

import future.keywords.in
import future.keywords.contains
import future.keywords.if
import data.terraform.lib

# Assert S3 security invariants across both Terraform HCL2 and Plan JSON.

deny contains msg if {
	some name, _ in lib.resources_of_type("aws_s3_bucket")
	not has_matching_encryption(name)
	msg := sprintf("S3 bucket '%s' has no aws_s3_bucket_server_side_encryption_configuration", [name])
}

has_matching_encryption(bucket_name) if {
	some _, enc in lib.resources_of_type("aws_s3_bucket_server_side_encryption_configuration")
	contains_bucket_ref(enc.bucket, bucket_name)
}

deny contains msg if {
	some name, pab in lib.resources_of_type("aws_s3_bucket_public_access_block")
	pab.block_public_acls != true
	msg := sprintf("S3 public access block '%s' does not set block_public_acls = true", [name])
}

deny contains msg if {
	some name, pab in lib.resources_of_type("aws_s3_bucket_public_access_block")
	pab.block_public_policy != true
	msg := sprintf("S3 public access block '%s' does not set block_public_policy = true", [name])
}

deny contains msg if {
	some name, pab in lib.resources_of_type("aws_s3_bucket_public_access_block")
	pab.ignore_public_acls != true
	msg := sprintf("S3 public access block '%s' does not set ignore_public_acls = true", [name])
}

deny contains msg if {
	some name, pab in lib.resources_of_type("aws_s3_bucket_public_access_block")
	pab.restrict_public_buckets != true
	msg := sprintf("S3 public access block '%s' does not set restrict_public_buckets = true", [name])
}

deny contains msg if {
	some name, _ in lib.resources_of_type("aws_s3_bucket")
	not has_public_access_block(name)
	msg := sprintf("S3 bucket '%s' has no aws_s3_bucket_public_access_block attached", [name])
}

has_public_access_block(bucket_name) if {
	some _, pab in lib.resources_of_type("aws_s3_bucket_public_access_block")
	contains_bucket_ref(pab.bucket, bucket_name)
}

deny contains msg if {
	some name, _ in lib.resources_of_type("aws_s3_bucket")
	not has_versioning(name)
	msg := sprintf("S3 bucket '%s' has no enabled versioning configuration", [name])
}

has_versioning(bucket_name) if {
	some _, v in lib.resources_of_type("aws_s3_bucket_versioning")
	contains_bucket_ref(v.bucket, bucket_name)
	some cfg in lib.as_array(v.versioning_configuration)
	cfg.status == "Enabled"
}

deny contains msg if {
	some name, _ in lib.resources_of_type("aws_s3_bucket")
	not has_bucket_policy(name)
	msg := sprintf("S3 bucket '%s' has no aws_s3_bucket_policy enforcing TLS transport", [name])
}

has_bucket_policy(bucket_name) if {
	some _, pol in lib.resources_of_type("aws_s3_bucket_policy")
	contains_bucket_ref(pol.bucket, bucket_name)
}

deny contains msg if {
	some name, policy_res in lib.resources_of_type("aws_s3_bucket_policy")
	lib.is_json_object(policy_res.policy)
	doc := json.unmarshal(policy_res.policy)
	not bucket_policy_denies_insecure_transport(doc)
	msg := sprintf("S3 bucket policy '%s' does not deny non-TLS transport", [name])
}

deny contains msg if {
	some name, policy_res in lib.resources_of_type("aws_s3_bucket_policy")
	is_string(policy_res.policy)
	not lib.is_json_object(policy_res.policy)
	not hcl_policy_denies_insecure_transport(policy_res.policy)
	msg := sprintf("S3 bucket policy '%s' HCL template does not deny non-TLS transport (aws:SecureTransport = false)", [name])
}

bucket_policy_denies_insecure_transport(doc) if {
	some stmt in lib.as_array(doc.Statement)
	stmt.Effect == "Deny"
	stmt.Condition.Bool["aws:SecureTransport"] in {"false", false}
}

hcl_policy_denies_insecure_transport(raw) if {
	regex.match(`Effect\s*=\s*"Deny"`, raw)
	regex.match(`"aws:SecureTransport"\s*=\s*("false"|false)`, raw)
}

contains_bucket_ref(ref, bucket_name) if {
	regex.match(sprintf(`(^|[^a-zA-Z0-9_])aws_s3_bucket\.%s([^a-zA-Z0-9_-]|$)`, [bucket_name]), ref)
}

contains_bucket_ref(ref, bucket_name) if {
	not contains(ref, "aws_s3_bucket.")
	ref == bucket_name
}
