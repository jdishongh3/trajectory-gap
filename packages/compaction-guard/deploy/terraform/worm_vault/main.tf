terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.40.0"
    }
  }
}

resource "aws_kms_key" "worm_ledger_cmk" {
  description             = "TrajectoryGate CompactionGuard WORM Audit Ledger KMS Key"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  tags = {
    Project     = "TrajectoryGate-CompactionGuard"
    Environment = var.environment
  }
}

resource "aws_kms_alias" "worm_ledger_alias" {
  name          = "alias/trajectorygate-compaction-guard-worm"
  target_key_id = aws_kms_key.worm_ledger_cmk.key_id
}

resource "aws_s3_bucket" "worm_audit_vault" {
  bucket              = var.bucket_name
  object_lock_enabled = true

  tags = {
    Project     = "TrajectoryGate-CompactionGuard"
    Environment = var.environment
    Compliance  = "SEC-17a-4-WORM"
  }
}

resource "aws_s3_bucket_public_access_block" "worm_public_block" {
  bucket                  = aws_s3_bucket.worm_audit_vault.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "worm_versioning" {
  bucket = aws_s3_bucket.worm_audit_vault.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "worm_sse" {
  bucket = aws_s3_bucket.worm_audit_vault.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.worm_ledger_cmk.arn
      sse_algorithm     = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_object_lock_configuration" "worm_lock" {
  bucket = aws_s3_bucket.worm_audit_vault.id
  depends_on = [
    aws_s3_bucket_versioning.worm_versioning
  ]

  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.retention_days
    }
  }
}

resource "aws_s3_bucket_policy" "enforce_tls_only" {
  bucket = aws_s3_bucket.worm_audit_vault.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.worm_audit_vault.arn,
          "${aws_s3_bucket.worm_audit_vault.arn}/*"
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      }
    ]
  })
}

data "aws_caller_identity" "current" {}

locals {
  notarizer_trusted_principals = length(var.trusted_principal_arns) > 0 ? var.trusted_principal_arns : [
    "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"
  ]
}

resource "aws_iam_role" "sidecar_notarizer_role" {
  name = "tg-compaction-guard-notarizer-${var.environment}"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = local.notarizer_trusted_principals }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "append_only_notarizer_policy" {
  name = "tg-worm-append-only"
  role = aws_iam_role.sidecar_notarizer_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AppendOnlyPutObject"
        Effect   = "Allow"
        Action   = ["s3:PutObject", "s3:PutObjectRetention"]
        Resource = "${aws_s3_bucket.worm_audit_vault.arn}/notarized-ledgers/*"
      },
      {
        Sid    = "ExplicitDenyDeleteAndBypass"
        Effect = "Deny"
        Action = [
          "s3:DeleteObject",
          "s3:DeleteObjectVersion",
          "s3:BypassGovernanceRetention",
          "s3:PutBucketObjectLockConfiguration"
        ]
        Resource = [
          aws_s3_bucket.worm_audit_vault.arn,
          "${aws_s3_bucket.worm_audit_vault.arn}/*"
        ]
      },
      {
        Sid      = "AllowKmsEncryptOnly"
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey", "kms:Encrypt"]
        Resource = aws_kms_key.worm_ledger_cmk.arn
      },
      {
        Sid    = "DenyKmsTamperAndUntag"
        Effect = "Deny"
        Action = [
          "kms:UntagResource",
          "kms:DisableKey",
          "kms:ScheduleKeyDeletion",
          "kms:PutKeyPolicy"
        ]
        Resource = aws_kms_key.worm_ledger_cmk.arn
      }
    ]
  })
}
