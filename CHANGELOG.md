# Changelog

All notable changes to **TrajectoryGate (`trajectory-gap`)** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased] — TrajectoryGate Ecosystem Integration (`CompactionGuard v1.0.1` GA)

### Added & Hardened
- **CompactionGuard (`packages/compaction-guard/`, `v1.0.1` GA, Apache-2.0):** Integrated and hardened TrajectoryGate's companion three-plane cryptographic policy airlock (`policy.sock` / `control.sock`), post-compaction constraint pinning, policy-bound monotonic sub-agent `CapabilityBundle` attenuation, `k-of-n` SoD CISO Quorum console, `O(1)` `IncrementalTaintCache` + `CompactionWindowAuditor`, power-loss torn-tail ledger recovery, ANSI OSC-52/BiDi terminal sanitization, `compaction-triage bench` 50-cycle P50/P95/P99 benchmark, pinned injection-safe composite GitHub Action (`uses: jdishongh3/compaction-guard@v1.0.1`), production WORM Incident Response Runbook (`docs/INCIDENT_RESPONSE_RUNBOOK.md`), and AWS S3 Object-Lock WORM notarization package to full GA parity (`ruff check` + `mypy --strict`, PEP 561 `py.typed`, PEP 639 metadata, `compaction-executor` daemon, `compaction-triage doctor`, 16-vector differential red-team matrix, 14 deterministic tests + Hypothesis stateful fuzzing, and Python 3.10–3.12 CI job in root `.github/workflows/ci.yml`).

---

## [1.0.0] — 2026-12-21 (General Availability / Production Stable)

### Added
- **Single-Source Version Architecture & PEP 561 Typing (`_version.py`, `py.typed`):** Eliminates cross-module version drift and marks `trajectory_gap` as a PEP 561 typed package (`Development Status :: 5 - Production/Stable`).
- **12-Control Cryptographic Self-Audit Engine (`doctor.py`, `trajectory-gap doctor`):** Runs zero-side-effect adversarial verification across Airlock, SSRF, `mcp.lock`, P-256 SLSA v1.0 attestation, CycloneDX 1.6 AI-BOM, SARIF 2.1.0, Policy-as-Code, `2-of-2` Passkey Quorum/SoD, TOCTOU/replay, Multi-Tenant RBAC, SQLite WAL tamper detection, and Memory Vault rollback — plus optional real workspace config/lockfile/policy validation.
- **Concurrency & Chaos Regression Suite (`tests/test_v1_ga_chaos_and_doctor.py`):** Verifies atomic single-use execution under a 10-thread simultaneous replay race (`1/10` winner, `9/10` `REPLAY_BLOCKED`), concurrent SQLite WAL RBAC issuance/revocation integrity, and full version/deploy parity.
- **Expanded Python 3.10–3.12 CI Matrix & `CHANGELOG.md`:** Full automated CI coverage across Python 3.10, 3.11, and 3.12.

---

## [0.9.0] — 2026-12-21

### Added
- **CycloneDX 1.6 AI-BOM / MCP-BOM / CBOM Exporter (`bom_exporter.py`, `trajectory-gap bom`):** Generates CycloneDX 1.6 JSON inventories (`purl` extraction for npm/PyPI/OCI pins, Policy-as-Code SHA-256, `cryptoProperties` CBOM) with NIST P-256 (`ES256`) DSSE signing & verification.
- **Persistent SQLite WAL Multi-Tenant RBAC (`audit_ledger.py`, `tenant_rbac.py`, `key-issue` / `key-list` / `key-revoke`, `relay --rbac`):** Persists SHA-256-hashed `tgk_*` Bearer API keys and revocations across restarts with hash-chained `API_KEY_ISSUED` / `API_KEY_REVOKED` events.
- **Production Observability & Deployment Kit (`commit_relay.py`, `Dockerfile`, `deploy/`):** Added `/healthz`, `/readyz`, and Prometheus `/metrics` endpoints on the Commit Relay plus a hardened non-root UID `10001` multi-stage `Dockerfile`, `deploy/docker-compose.yml`, read-only rootfs `deploy/k8s-deployment.yaml`, and 6-panel `deploy/grafana-dashboard.json`.

---

## [0.8.0] — 2026-12-21

### Added
- **Asymmetric NIST P-256 (`ES256`) `mcp.lock` Attestation & SLSA v1.0 Provenance (`lock_attestation.py`, `keygen`, `attest`, `verify --attestation --public-key`, `action.yml`):** Zero-dependency OpenSSL-interoperable SPKI/SEC1/PKCS#8 PEM key handling and DSSE v1 / in-toto SLSA v1.0 attestations defeating dual-file PR tampering.
- **Multi-Tenant RBAC & Scoped API Keys (`tenant_rbac.py`, `commit_relay.py`):** Hard tenant isolation across proposals, decisions, verifications, and SIEM exports, blocking agent self-approval and operator role spoofing.
- **Full `asyncio` Agent SDK & Official MCP Client Wrapper (`adapters.py`):** Added `@guard.protect_async_tool`, `aexecute_tool`, `aintercept_openai_tool_call`, `aintercept_anthropic_tool_use`, and `wrap_mcp_client_call`.

---

## [0.7.0] — 2026-12-21

### Added
- **Drop-In Agent SDK & OpenAI / Anthropic Interceptors (`adapters.py`, `examples/live_sdk_adapter_demo.py`):** Zero-dependency `@guard.protect_tool`, `intercept_openai_tool_call`, and `intercept_anthropic_tool_use` chaining Airlock, Policy-as-Code, Quorum, TOCTOU, and replay enforcement.
- **SSRF-Hardened Outbound Signed Webhooks & Callback Endpoint (`webhook_dispatcher.py`, `POST /api/v1/webhooks/decision`):** `X-TrajectoryGate-Signature-256` HMAC-signed Slack Block Kit, PagerDuty Events v2, and generic JSON alerts plus replay-protected callbacks that can never downgrade Passkey-mandatory `TIER_3` approvals.
- **OASIS SARIF 2.1.0 GitHub Code Scanning Alerts (`sarif_exporter.py`, `verify --sarif-out`, `action.yml`):** Stable `TG-MCP-001`..`TG-MCP-008` rule IDs with CWE/ATLAS tags, CVSS `security-severity`, exact `mcp.json` line numbers, and `partialFingerprints` (+ live SARIF 2.1.0 preview in `docs/lab.html`).

---

## [0.6.0] — 2026-12-19

### Added
- **Declarative Policy-as-Code Engine (`policy_engine.py`, `examples/enterprise_policy.json`, `policy-eval`):** Git-versioned SHA-256-pinned rules with glob matching, predicates, `DENY`, and fail-closed defaults.
- **Multi-Approver `k-of-n` Passkey Quorum & Segregation of Duties (`commit_relay.py`, `passkey_auth.py`):** Per-credential challenge replay keys, `PENDING_QUORUM`, `SOD_VIOLATION_BLOCKED`, `required_roles`, and single-veto rejection.
- **Zero-CDN Browser Security Lab (`docs/lab.html`):** Interactive 4-tab Web Crypto (`SHA-256` & `NIST P-256 ECDSA`) security sandbox.

---

## [0.5.0] — 2026-12-19

### Added
- **Crash-Safe SQLite WAL Hash-Chained Audit Ledger (`audit_ledger.py`, `audit-verify`):** Persists proposals, consumed single-use token hashes, Passkeys, `signCount`s, and tamper-evident SHA-256/HMAC event chains.
- **RFC 8949 CBOR / COSE EC2 `ES256` FIDO2 Hardware Attestation Parser (`passkey_auth.py`).**
- **Enterprise SIEM & OpenTelemetry Exporters (`siem_exporter.py`, `audit-export`):** Splunk/Sentinel CEF, MITRE ATLAS JSONL, and OTLP/HTTP `resourceSpans`.

---

## [0.4.0] — 2026-12-19

### Added
- **Zero-Dependency WebAuthn FIDO2 / NIST P-256 (`ES256`) Step-Up Verifier (`passkey_auth.py`):** Cross-verified against OpenSSL and browser Web Crypto.
- **Streamable-HTTP & SSE Remote MCP Edge Gateway Proxy (`http_mcp_proxy.py`):** Inline rug-pull blocker, `/health`, `/metrics`, `/api/v1/traces`, and `POST /admin/kill-switch`.
- **Keyless PyPI OIDC Publish Workflow (`.github/workflows/publish.yml`).**

---

## [0.3.0] — 2026-12-19

### Added
- **Live JSON-RPC 2.0 Stdio MCP Introspector & Inline Security Proxy (`mcp_proxy.py`).**
- **Hash-Chained Memory Plane Rollback Vault (`memory_vault.py`):** Transitive taint BFS, atomic rollback, and HMAC-signed 72-hour IR bundles.
- **Interactive 10-Slide Technical Architecture & Verification Dossier (`docs/deck.html`).**

---

## [0.1.0] – [0.2.1] — 2026-12-19

### Added
- Initial companion reference engine for *The Trajectory Gap* (ISBN `979-8-1541-3749-9`): Two-Room Pydantic Airlock (`airlock.py`), MCP Manifest Pinning & SSRF Auditing (`mcp_pinning.py`), `mcp.lock` CI Gate & GitHub Action (`mcp_lock.py`, `action.yml`), Four-Plane Commit Ladder (`commit_ladder.py`), Out-of-Band Commit Relay (`commit_relay.py`), `TCR@N` Statistical Harness (`tcr_harness.py`), 25-Point CISO Scorecard (`scorecard.py`), and `N = 100` Official MCP Registry Empirical Audit (`scripts/audit_mcp_registry.py`, `reports/MCP_REGISTRY_AUDIT.md`).
