package terraform.security.network

import future.keywords.in
import future.keywords.contains
import future.keywords.if
import data.terraform.lib

sensitive_ports := {22, 3389, 3306, 5432, 6379, 27017}

# No security group rule may open a sensitive port to 0.0.0.0/0.
deny contains msg if {
	some name, rule in lib.resources_of_type("aws_security_group_rule")
	rule.type == "ingress"
	some cidr in cidr_blocks(rule)
	cidr == "0.0.0.0/0"
	port_in_range(rule, sensitive_ports)
	msg := sprintf("Security group rule '%s' opens a sensitive port to 0.0.0.0/0", [name])
}

cidr_blocks(rule) = rule.cidr_blocks if {
	rule.cidr_blocks
}

cidr_blocks(rule) = [] if {
	not rule.cidr_blocks
}

port_in_range(rule, ports) if {
	some p in ports
	rule.from_port <= p
	p <= rule.to_port
}

# Any ingress rule with 0.0.0.0/0 must be strictly restricted to HTTPS 443.
deny contains msg if {
	some name, rule in lib.resources_of_type("aws_security_group_rule")
	rule.type == "ingress"
	"0.0.0.0/0" in cidr_blocks(rule)
	not ports_are_https_only(rule)
	msg := sprintf("Security group rule '%s' opens 0.0.0.0/0 to non-HTTPS ports (%d-%d)", [name, rule.from_port, rule.to_port])
}

ports_are_https_only(rule) if {
	rule.from_port == 443
	rule.to_port == 443
}

# Subnets must never auto-assign public IP addresses.
deny contains msg if {
	some name, subnet in lib.resources_of_type("aws_subnet")
	subnet.map_public_ip_on_launch == true
	msg := sprintf("Subnet '%s' must not set map_public_ip_on_launch = true", [name])
}

# Data-tier route tables must never contain a 0.0.0.0/0 default route.
deny contains msg if {
	some name, rt in lib.resources_of_type("aws_route_table")
	is_data_tier(name)
	some route in lib.as_array(rt.route)
	route.cidr_block == "0.0.0.0/0"
	msg := sprintf("Data-tier route table '%s' has a default route to the internet — segmentation violated", [name])
}

is_data_tier(name) if {
	contains(name, "data")
}
