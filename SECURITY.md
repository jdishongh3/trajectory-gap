# Security Policy & Responsible Research Scope

## Open-Core Scope & Dual-Use Safeguards

`trajectory-gap` (https://github.com/jdishongh3/trajectory-gap) is the MIT-licensed open-source developer CLI and runtime enforcement SDK for **TrajectoryGate**, accompanying *The Trajectory Gap: Hostile Context, Agent Boundaries, and the New Doctrine of Enterprise AI Security* (ISBN `979-8-1541-3749-9`) by Jacob William Dishongh.

By design, this public repository **excludes**:
- Live adversarial multi-turn prompt-elicitation corpora and model-specific jailbreak payloads
- Unpatched third-party vendor or protocol vulnerability reproduction scripts
- Hosted multi-tenant Passkey/WebAuthn authority keys and proprietary anomaly heuristics

## Reporting a Vulnerability

If you discover a security defect or validation bypass in any defensive primitive (`airlock.py`, `mcp_pinning.py`, `mcp_lock.py`, `commit_ladder.py`, `commit_relay.py`), please open a GitHub Security Advisory draft at `https://github.com/jdishongh3/trajectory-gap/security/advisories/new`.
