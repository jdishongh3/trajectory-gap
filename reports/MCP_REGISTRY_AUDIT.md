# Empirical MCP Supply-Chain & Boundary Audit Report

- **Source Catalog:** `https://registry.modelcontextprotocol.io/v0.1/servers`
- **Servers Audited (`N`):** `100`
- **Generated (UTC):** `2026-12-19T17:08:00Z`
- **Methodology:** Deterministic static metadata inspection + 95% Wilson score confidence intervals (`trajectory-gap v0.2.0`).

## Summary Findings

| Risk Vector | Count (`n / N`) | Observed Rate | 95% Wilson CI | Architectural Mitigation in `trajectory-gap` |
| :--- | :---: | :---: | :---: | :--- |
| **Missing Cryptographic Artifact/Tool Digest Pin** | `100 / 100` | **100.0%** | `96.3% – 100.0%` | `trajectory-gap lock` (`mcp.lock` SHA-256 pinning) |
| **Ambient Static Secret / API Key Requested in Env** | `0 / 100` | **0.0%** | `0.0% – 3.7%` | Plane separation + out-of-band `CommitRelayStore` |
| **High-Privilege Shell / DB / Financial Surface** | `2 / 100` | **2.0%** | `0.6% – 7.0%` | Four-Tier `CommitLadderGate` + HMAC step-up tokens |
| **Floating or Unpinned Version (`latest` / missing)** | `0 / 100` | **0.0%** | `0.0% – 3.7%` | `trajectory-gap verify` GitHub Action PR gate |
| **Non-TLS / Loopback / Metadata Remote Endpoint** | `0 / 100` | **0.0%** | `0.0% – 3.7%` | `audit_endpoint_ssrf` cloud-metadata & TLS enforcement |

## Why `mcp.lock` + Out-of-Band Commit Gates Are Necessary

MCP registries authenticate namespace ownership and host discovery metadata, not runtime tool-manifest immutability or least-privilege execution bounds. Without a committed `mcp.lock` SHA-256 digest and an out-of-band `TIER_3` commit gate, an upstream package update or indirect prompt-injection payload in the Context Plane can silently steer ambient credentials in the Execution Plane.
