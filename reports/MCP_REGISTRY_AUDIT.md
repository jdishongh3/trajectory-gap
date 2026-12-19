# Empirical MCP Supply-Chain & Boundary Audit Report

- **Source Catalog:** `https://registry.modelcontextprotocol.io/v0.1/servers (deduplicated latest unique servers)`
- **Servers Audited (`N`):** `100`
- **Generated (UTC):** `2026-12-19T17:34:09Z`
- **Methodology:** Deterministic static metadata inspection + 95% Wilson score confidence intervals (`trajectory-gap v0.4.0`).

## Summary Findings

| Risk Vector | Count (`n / N`) | Observed Rate | 95% Wilson CI | Architectural Mitigation in `trajectory-gap` |
| :--- | :---: | :---: | :---: | :--- |
| **Missing Cryptographic Artifact/Tool Digest Pin** | `100 / 100` | **100.0%** | `96.3% – 100.0%` | `trajectory-gap lock` (`mcp.lock` SHA-256 pinning) |
| **Ambient Static Secret / Auth Header Requested** | `11 / 100` | **11.0%** | `6.3% – 18.6%` | Plane separation + out-of-band `CommitRelayStore` |
| **High-Privilege Shell / DB / Financial Surface** | `2 / 100` | **2.0%** | `0.6% – 7.0%` | Four-Tier `CommitLadderGate` + HMAC step-up tokens |
| **Floating or Unpinned Version (`latest` / range / missing)** | `0 / 100` | **0.0%** | `0.0% – 3.7%` | `trajectory-gap verify` GitHub Action PR gate |
| **Non-TLS / Loopback / Metadata Remote Endpoint** | `0 / 100` | **0.0%** | `0.0% – 3.7%` | `audit_endpoint_ssrf` cloud-metadata & TLS enforcement |

## Sample Flagged Unique Servers

| Server Name | Version | Triggered Risk Signals |
| :--- | :---: | :--- |
| `ac.colleague/meeting-polls` | `0.2.0` | `missing_artifact_digest_pin` |
| `ac.compare/air-conditioners` | `1.2.0` | `missing_artifact_digest_pin` |
| `ac.inference.sh/mcp` | `2.0.1` | `missing_artifact_digest_pin` |
| `ac.mizan/registry` | `1.2.0` | `missing_artifact_digest_pin` |
| `ac.snag/snag` | `1.0.0` | `missing_artifact_digest_pin` |
| `ac.tandem/docs-mcp` | `0.3.2` | `missing_artifact_digest_pin` |
| `academy.apexai/apex-ai-academy` | `1.0.2` | `missing_artifact_digest_pin`, `ambient_secret_env(header:Authorization)` |
| `academy.ase/periodic-system` | `2026.4.1` | `missing_artifact_digest_pin` |
| `academy.careercopilot/career-co-pilot` | `2.0.0` | `missing_artifact_digest_pin` |
| `academy.jasonlau/classes` | `1.0.0` | `missing_artifact_digest_pin` |
| `academy.mycontent/google-ads` | `0.1.0` | `missing_artifact_digest_pin` |
| `academy.serviceengineer/se-ai` | `1.0.1` | `missing_artifact_digest_pin` |

## Why `mcp.lock` + Out-of-Band Commit Gates Are Necessary

MCP registries authenticate namespace ownership and host discovery metadata, not runtime tool-manifest immutability or least-privilege execution bounds. Without a committed `mcp.lock` SHA-256 digest and an out-of-band `TIER_3` commit gate, an upstream package update or indirect prompt-injection payload in the Context Plane can silently steer ambient credentials in the Execution Plane.
