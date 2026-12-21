variable "bucket_name" {
  description = "Globally unique name for TrajectoryGate WORM S3 Object-Lock audit ledger vault"
  type        = string
  default     = "trajectorygate-compaction-guard-worm-vault"
}

variable "retention_days" {
  description = "Mandatory WORM COMPLIANCE retention period in days"
  type        = number
  default     = 365

  validation {
    condition     = var.retention_days >= 1
    error_message = "retention_days must be at least 1 day."
  }
}

variable "environment" {
  description = "Deployment environment tag"
  type        = string
  default     = "production"
}

variable "trusted_principal_arns" {
  description = "Optional list of least-privilege IAM role/service principal ARNs permitted to assume the notarizer role (defaults to current account root if empty)"
  type        = list(string)
  default     = []
}
