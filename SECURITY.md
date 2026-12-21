# Security Policy & Responsible Disclosure

## Open-Core Scope & Dual-Use Safeguards

**TrajectoryGate (`trajectory-gap` v1.0.0 GA)** ([https://github.com/jdishongh3/trajectory-gap](https://github.com/jdishongh3/trajectory-gap)) is the MIT-licensed open-source CLI, GitHub Action, and Python/Pydantic v2 runtime security engine accompanying ***The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security*** (ISBN `979-8-1541-3749-9`) by Jacob William Dishongh.

By design, this public repository **excludes**:
- Live adversarial multi-turn prompt-elicitation corpora and model-specific jailbreak payloads
- Unpatched third-party vendor or protocol vulnerability reproduction scripts
- Hosted multi-tenant production signing keys and deployment-specific private configurations

## Covered Security Surfaces (`v1.0.0` GA)

The following defensive boundaries are actively maintained and covered by automated regression, concurrency chaos, and self-audit CI gates (`trajectory-gap doctor` & `compaction-triage doctor`):

- **Supply-Chain & Attestation:** `mcp_lock.py`, `mcp_pinning.py`, `lock_attestation.py` (NIST P-256 DSSE / SLSA v1.0), `bom_exporter.py` (CycloneDX 1.6 AI-BOM/CBOM), `sarif_exporter.py`, and `action.yml`
- **Runtime Airlock & Proxy Enforcement:** `airlock.py`, `adapters.py` (sync/async SDK), `mcp_proxy.py` (stdio JSON-RPC 2.0), `http_mcp_proxy.py` (Streamable-HTTP/SSE), and `webhook_dispatcher.py`
- **Commit Authority, RBAC & Audit:** `commit_ladder.py`, `commit_relay.py`, `policy_engine.py`, `passkey_auth.py` (WebAuthn FIDO2 / P-256), `tenant_rbac.py`, `audit_ledger.py` (SQLite WAL), `memory_vault.py`, and `siem_exporter.py`
- **Companion Three-Plane Post-Compaction Airlock:** [`packages/compaction-guard/`](packages/compaction-guard/) ([`jdishongh3/compaction-guard`](https://github.com/jdishongh3/compaction-guard), Apache-2.0)

## Reporting a Vulnerability

If you discover a security defect, cryptographic flaw, or validation bypass in any defensive primitive in this repository, please report it privately via a GitHub Security Advisory draft:

- **Preferred Channel:** [https://github.com/jdishongh3/trajectory-gap/security/advisories/new](https://github.com/jdishongh3/trajectory-gap/security/advisories/new)
- **Target Response:** Initial acknowledgment within **48 hours** and coordinated disclosure upon verified patch release.

Please do not open public GitHub issues for unpatched security vulnerabilities.
