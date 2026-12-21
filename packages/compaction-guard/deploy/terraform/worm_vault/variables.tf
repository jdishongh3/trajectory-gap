variable "bucket_name" {
  description = "Globally unique name for TrajectoryGate WORM S3 Object-Lock audit ledger vault"
  type        = string
  default     = "trajectorygate-compaction-guard-worm-vault"
}

variable "retention_days" {
  description = "Mandatory WORM COMPLIANCE retention period in days"
  type        = number
  default     = 365
}

variable "environment" {
  description = "Deployment environment tag"
  type        = string
  default     = "production"
}
