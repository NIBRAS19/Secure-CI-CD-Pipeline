package terraform.security.database

import future.keywords.in
import future.keywords.contains
import future.keywords.if
import data.terraform.lib

# Assert RDS PostgreSQL isolation, KMS encryption, HA, and Secrets Manager CMK encryption.

deny contains msg if {
	some name, db in lib.resources_of_type("aws_db_instance")
	db.publicly_accessible != false
	msg := sprintf("RDS instance '%s' must explicitly set publicly_accessible = false", [name])
}

deny contains msg if {
	some name, db in lib.resources_of_type("aws_db_instance")
	db.storage_encrypted != true
	msg := sprintf("RDS instance '%s' must enforce storage_encrypted = true", [name])
}

deny contains msg if {
	some name, db in lib.resources_of_type("aws_db_instance")
	not db.kms_key_id
	msg := sprintf("RDS instance '%s' must specify a customer-managed kms_key_id", [name])
}

deny contains msg if {
	some name, db in lib.resources_of_type("aws_db_instance")
	db.multi_az == false
	msg := sprintf("RDS instance '%s' must not disable multi_az", [name])
}

deny contains msg if {
	some name, db in lib.resources_of_type("aws_db_instance")
	db.deletion_protection == false
	msg := sprintf("RDS instance '%s' must not disable deletion_protection", [name])
}

deny contains msg if {
	some name, db in lib.resources_of_type("aws_db_instance")
	db.iam_database_authentication_enabled != true
	msg := sprintf("RDS instance '%s' must enable iam_database_authentication_enabled = true", [name])
}

deny contains msg if {
	some name, db in lib.resources_of_type("aws_db_instance")
	is_number(db.backup_retention_period)
	db.backup_retention_period < 7
	msg := sprintf("RDS instance '%s' backup_retention_period (%d) must be at least 7 days", [name, db.backup_retention_period])
}

deny contains msg if {
	some name, secret in lib.resources_of_type("aws_secretsmanager_secret")
	not secret.kms_key_id
	msg := sprintf("Secrets Manager secret '%s' must specify a customer-managed kms_key_id", [name])
}
