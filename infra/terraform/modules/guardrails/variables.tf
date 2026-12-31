variable "project_name" {
  description = "Short project identifier used to scope boundary ARNs."
  type        = string
}

variable "environment" {
  description = "Environment name (dev, staging, prod)."
  type        = string
}
