output "worm_bucket_name" {
  value = aws_s3_bucket.worm_audit_vault.bucket
}

output "worm_bucket_arn" {
  value = aws_s3_bucket.worm_audit_vault.arn
}

output "kms_key_arn" {
  value = aws_kms_key.worm_ledger_cmk.arn
}

output "notarizer_role_arn" {
  value = aws_iam_role.sidecar_notarizer_role.arn
}
