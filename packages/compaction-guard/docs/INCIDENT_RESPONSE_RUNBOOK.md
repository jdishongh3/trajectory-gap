# TrajectoryGate CompactionGuard — Incident Response & WORM Forensic Runbook

This runbook defines operational triage, offline WORM audit verification, containment, crash recovery, and break-glass KMS procedures for **TrajectoryGate CompactionGuard (`compaction-guard` v1.0.1 GA)** deployments operating with three-plane Unix-socket isolation (`policy.sock` / `control.sock`), `HashChainedAuditLog`, and AWS S3 Object-Lock (`COMPLIANCE`) + KMS notarization (`deploy/terraform/worm_vault/`).

> **Terminal Hygiene Rule:** Untrusted tool outputs, poisoned compaction drafts, and adversary-controlled arguments frequently contain ANSI `OSC-52` clipboard-exfiltration sequences (`\x1b]52;...`), CSI terminal escapes, Trojan-Source Unicode BiDi overrides (`U+202E`), or Unicode Tag smuggling codepoints (`U+E0000..U+E007F`). Always inspect ledgers through `compaction-triage` (which sanitizes all terminal text via `sanitize_terminal_text()`) or `jq`, never raw `cat` or `less -R`.

---

## 1. Severity Matrix & `compaction-triage` Exit Codes

| Exit Code | Command(s) | Severity | Meaning | Immediate Operator Action |
| :---: | :--- | :--- | :--- | :--- |
| **`0`** | `verify`, `replay`, `doctor`, `redteam`, `bench` | Informational | Hash chain verified intact, all 16/16 red-team vectors mitigated, or benchmark P99 budgets met with verified audit chain. | Archive forensic report; no containment required. |
| **`1`** | `doctor`, `redteam`, `bench` | SEV-2 / CI Blocker | Security self-audit regression, vector mitigation failure, or P99 compaction/UDS latency budget breach. | Halt rollout/deployment; inspect JSON `controls` or `budget_breaches` output and remediate before promotion. |
| **`2`** | `verify`, `replay` | **SEV-1 (Tamper / Corruption)** | Broken SHA-256 hash chain (`entry_hash_tampered_at_seq_*`, `prev_hash_mismatch_at_seq_*`), sequence gap (`sequence_gap_at_line_*`), missing ledger, or trailing partial JSON after crash. | Follow **SOP-03** immediately: differentiate power-loss torn tail from committed-row tampering; quarantine containers if committed rows diverged. |

---

## 2. SOP-01: Offline S3 Object-Lock WORM Forensic Verification

Assume the read-only forensic audit role on an isolated SecOps workstation and pull the immutable S3 Object-Lock `COMPLIANCE` checkpoint before inspecting local container volumes:

```bash
export WORM_BUCKET="<your-worm-bucket-name>"
export CHECKPOINT_KEY="notarized-ledgers/<checkpoint-id>-<head16>.jsonl"
export CASE_DIR="./case-$(date -u +%Y%m%dT%H%M%SZ)"

mkdir -p "${CASE_DIR}"

# 1. Fetch WORM-locked ledger checkpoint over TLS (DenyInsecureTransport enforced)
aws s3 cp "s3://${WORM_BUCKET}/${CHECKPOINT_KEY}" "${CASE_DIR}/worm_ledger.jsonl"

# 2. Verify cryptographic SHA-256 hash-chain continuity (expect exit code 0)
compaction-triage verify "${CASE_DIR}/worm_ledger.jsonl" --json \
  | tee "${CASE_DIR}/verify_report.json"

# 3. Replay recorded evaluations against a tightened enterprise PolicyPin
compaction-triage replay "${CASE_DIR}/worm_ledger.jsonl" \
  --policy ./strict_forensic_policy.json \
  --json | tee "${CASE_DIR}/replay_divergences.json"
```

Compare `head_hash` and `verified_entries` from the S3 WORM copy against the local pod/container ledger volume. Any discrepancy in `head_hash` for an earlier `seq` indicates post-hoc local tampering (**SEV-1** -> **SOP-04**).

---

## 3. SOP-02: Triaging Policy Blocks & Tier-3 CISO Quorum Escalations

When `SignedPolicyGate` or `OutOfBandSemanticVerifier` denies a tool call, inspect the audit entry `reason` field:

- **Indirect Prompt Injection / Covert Unicode / Obfuscated SSRF** (`semantic_policy_reject:prompt_injection_artifact_in_args`, `unicode_homoglyph_or_bidi_smuggling`, `ssrf_private_or_metadata_ip:*`):
  - Treat the upstream document/API payload as hostile. Isolate the data source and verify `CompactionWindowAuditor` stripped leaked indicators from authoritative sections (`Goals`, `Constraints`).
- **Tier Downgrade Spoofing / Path Smuggling** (`tier_downgrade_spoofing_blocked:*`, `pinned_denied_path:*`, `outside_allowed_path_jail:*`):
  - Escalate to **SEV-2**. Audit the agent prompt lineage and verify sub-agent `CapabilityBundle` attenuation bounds.
- **Tier-3 Quarantine (`tier3_ciso_quorum_required` / `insufficient_ciso_quorum` / `sod_duplicate_operator_blocked`)**:
  - When an operator legitimately authorizes a quarantined Tier-3 action, compute/confirm the canonical `args_sha256` from the audit log and issue distinct-operator out-of-band co-signatures without placing secrets on process command lines:

```bash
# Preferred: read 32-byte hex signing key from protected secret file or environment
compaction-triage ciso-approve \
  --tool transfer_funds \
  --args-sha256 "<64-hex-canonical-args-sha256>" \
  --operator "ciso@company.com" \
  --secret-file /run/secrets/cg_ciso_secret.hex
```

Remember: all Tier-3 approval tokens are **single-use** (`ciso_approval_replay_blocked` on reuse) and enforce **Segregation of Duties** (distinct `operator_id` per required quorum seat).

---

## 4. SOP-03: Cryptographic Tamper vs. Power-Loss Torn-Tail Recovery

When `compaction-triage verify` exits with code **`2`**:

1. **Committed-Row Tampering (`entry_hash_tampered_at_seq_*`, `prev_hash_mismatch_at_seq_*`, `sequence_gap_at_line_*`) -> SEV-1:**
   - Do **not** run recovery or modify the ledger in place.
   - Snapshot the container/EBS volume immediately, preserve the raw file SHA-256 checksum, and execute **SOP-04**.
2. **Non-Adversarial Power-Loss Torn Tail (`malformed_json_at_line_<last>` lacking a trailing `\n`):**
   - Sudden OOM-kill or host power loss mid-write can leave an uncommitted trailing partial JSON fragment without a newline terminator.
   - Copy the ledger to a forensic backup first (`cp ledger.jsonl ledger.jsonl.bak`), then open with `recover_existing=True` so `HashChainedAuditLog` performs an atomic `os.ftruncate` + `os.fsync` back to the last complete `\n` and immediately re-verifies every remaining committed entry:

```python
from compaction_guard import HashChainedAuditLog

ledger = HashChainedAuditLog("/var/log/compaction-guard/audit.jsonl", recover_existing=True)
print("Repaired torn bytes:", ledger.torn_tail_bytes_repaired, "Verified entries:", ledger.count)
```

> **Invariant:** `recover_existing=True` **never** repairs or skips tampered committed lines — if any committed line before the trailing `\n` fails SHA-256 chain verification, `HashChainedAuditLog` still fails closed with `RuntimeError`.

---

## 5. SOP-04: Three-Plane Container Containment & Key Rotation

For **SEV-1** incidents (committed-row tamper, repeated `dispatch_lease_args_tampered` / `dispatch_lease_replay_blocked` probes, or suspected worker compromise):

1. **Preserve Evidence:** Capture container logs (`compaction-sidecar`, `compaction-executor`, `agent-worker`) and snapshot the audit ledger volume.
2. **Isolate & Quiesce:** Stop the worker while keeping the sidecar/executor socket volumes unmounted from untrusted workloads:
   ```bash
   docker compose -f docker-compose.sidecar.yml stop agent-worker
   docker compose -f docker-compose.sidecar.yml logs --no-color > "${CASE_DIR}/three_plane_logs.txt"
   docker compose -f docker-compose.sidecar.yml down
   ```
3. **Verify Socket & Seccomp Posture:** Confirm `policy.sock` and `control.sock` are `0600`, `compaction-executor` runs with `network_mode: none`, `read_only: true`, `cap_drop: [ALL]`, and `deploy/seccomp/executor-seccomp.json`.
4. **Rotate Cryptographic Material:** Rotate `CG_LEASE_SECRET` (minimum 32 random bytes), `SignedPolicyGate` `signing_secret`, and `CG_CISO_SECRET_HEX` via your enterprise secrets manager before restarting the three-plane stack.

---

## 6. SOP-05: Break-Glass AWS KMS Recovery for the WORM Vault

If the WORM vault KMS CMK provisioned by `deploy/terraform/worm_vault/` is disabled or scheduled for deletion during an incident, recover it immediately with your KMS break-glass principal:

```bash
export AWS_REGION="<your-region>"
export KEY_ID="$(aws kms describe-key --region "${AWS_REGION}" --key-id "alias/trajectorygate-compaction-worm" --query 'KeyMetadata.KeyId' --output text)"

aws kms cancel-key-deletion --region "${AWS_REGION}" --key-id "${KEY_ID}" 2>/dev/null || true
aws kms enable-key --region "${AWS_REGION}" --key-id "${KEY_ID}"
```

---

## 7. Continuous Pre-Deployment Readiness Gates

Every production release and PR must pass all five deterministic gates (mirrored in `.github/workflows/security-ci.yml` and `action.yml`):

```bash
ruff check src tests
mypy --strict src
pytest -v
compaction-triage doctor --json
compaction-triage bench --cycles 50 --json
```
