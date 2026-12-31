package terraform.security.iam

import future.keywords.in
import future.keywords.contains
import future.keywords.if
import data.terraform.lib

# Assert least-privilege IAM, permission boundaries, and zero long-lived CI keys
# across both Terraform HCL2 and Plan JSON.

# Enforce zero long-lived static IAM access keys in IaC (OIDC federation required).
deny contains msg if {
	some name, _ in lib.resources_of_type("aws_iam_access_key")
	msg := sprintf("Static IAM access key '%s' is forbidden — use AWS OIDC federation instead", [name])
}

deny contains msg if {
	some name, _ in lib.resources_of_type("aws_iam_user")
	msg := sprintf("Static IAM user '%s' is forbidden — use federated IAM roles", [name])
}

# Every IAM role created by this stack must carry a permissions_boundary.
deny contains msg if {
	some name, role in lib.resources_of_type("aws_iam_role")
	not role.permissions_boundary
	msg := sprintf("IAM role '%s' has no permissions_boundary set", [name])
}

# Validate OIDC identity providers enforce HTTPS and STS audience.
deny contains msg if {
	some name, provider in lib.resources_of_type("aws_iam_openid_connect_provider")
	not startswith(provider.url, "https://")
	msg := sprintf("OIDC provider '%s' must use an https:// URL", [name])
}

deny contains msg if {
	some name, provider in lib.resources_of_type("aws_iam_openid_connect_provider")
	not ("sts.amazonaws.com" in provider.client_id_list)
	msg := sprintf("OIDC provider '%s' must restrict client_id_list to sts.amazonaws.com", [name])
}

# Catch inline/managed policies granting Action="*" on Resource="*" (JSON inputs).
deny contains msg if {
	some name, raw in raw_iam_policies
	lib.is_json_object(raw)
	doc := json.unmarshal(raw)
	stmt := statements(doc)[_]
	stmt.Effect == "Allow"
	action_is_wildcard(stmt.Action)
	resource_is_wildcard(stmt.Resource)
	msg := sprintf("IAM policy '%s' grants Action=* on Resource=* (unscoped admin access)", [name])
}

# Catch inline/managed policies granting Action="*" on Resource="*" (HCL2 jsonencode templates).
deny contains msg if {
	some name, raw in raw_iam_policies
	is_string(raw)
	not lib.is_json_object(raw)
	regex.match(`Effect\s*=\s*"Allow"`, raw)
	regex.match(`Action\s*=\s*("\*"|\[\s*"\*"\s*\])`, raw)
	regex.match(`Resource\s*=\s*("\*"|\[\s*"\*"\s*\])`, raw)
	msg := sprintf("IAM policy '%s' grants Action=* on Resource=* in HCL template (unscoped admin access)", [name])
}

raw_iam_policies[name] = res.policy if {
	some name, res in lib.resources_of_type("aws_iam_role_policy")
}

raw_iam_policies[name] = res.policy if {
	some name, res in lib.resources_of_type("aws_iam_policy")
}

statements(doc) = s if {
	is_array(doc.Statement)
	s := doc.Statement
}

statements(doc) = [doc.Statement] if {
	not is_array(doc.Statement)
}

action_is_wildcard(a) if {
	a == "*"
}

action_is_wildcard(a) if {
	is_array(a)
	"*" in a
}

resource_is_wildcard(r) if {
	r == "*"
}

resource_is_wildcard(r) if {
	is_array(r)
	"*" in r
}

# Assume-role trust policies must never trust Principal = "*" (JSON inputs).
deny contains msg if {
	some name, role in lib.resources_of_type("aws_iam_role")
	lib.is_json_object(role.assume_role_policy)
	doc := json.unmarshal(role.assume_role_policy)
	stmt := statements(doc)[_]
	stmt.Effect == "Allow"
	principal_is_wildcard(stmt.Principal)
	msg := sprintf("IAM role '%s' trust policy allows Principal = \"*\"", [name])
}

# Assume-role trust policies must never trust Principal = "*" (HCL2 jsonencode templates).
deny contains msg if {
	some name, role in lib.resources_of_type("aws_iam_role")
	is_string(role.assume_role_policy)
	not lib.is_json_object(role.assume_role_policy)
	regex.match(`Effect\s*=\s*"Allow"`, role.assume_role_policy)
	regex.match(`Principal\s*=\s*("\*"|\{[^}]*AWS\s*=\s*"\*")`, role.assume_role_policy)
	msg := sprintf("IAM role '%s' trust policy allows Principal = \"*\" in HCL template", [name])
}

principal_is_wildcard(p) if {
	p == "*"
}

principal_is_wildcard(p) if {
	p.AWS == "*"
}
