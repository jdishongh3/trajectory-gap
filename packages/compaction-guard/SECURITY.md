# Security Policy & Responsible Disclosure

## Scope (`compaction-guard` v1.0.0 GA)

**TrajectoryGate CompactionGuard (`compaction-guard`)** ([https://github.com/jdishongh3/compaction-guard](https://github.com/jdishongh3/compaction-guard)) is the Apache-2.0 licensed three-plane cryptographic policy airlock, post-compaction constraint enforcement engine, monotonic sub-agent capability attenuation library, and AWS S3 Object-Lock WORM audit notarizer built by **TrajectoryGate** ([`@jdishongh3`](https://github.com/jdishongh3)).

## Covered Security Boundaries

- **Policy Pinning & Capability Attenuation:** `src/compaction_guard/policy_gate.py` (`PolicyPin`, `SignedPolicyGate`, `CapabilityBundle`, `guarded_generate_content_stream`)
- **Out-of-Band Semantic & SSRF Airlock:** `src/compaction_guard/semantic.py` (`OutOfBandSemanticVerifier`)
- **Three-Plane Unix-Socket Isolation & Leases:** `src/compaction_guard/sidecar.py` (`policy.sock`, `DispatchLease`) and `src/compaction_guard/executor.py` (`control.sock`, `SandboxedToolExecutor`)
- **Tier-3 Governance & WORM Observability:** `src/compaction_guard/ciso_console.py` (`k-of-n` SoD Quorum), `src/compaction_guard/observability.py` (`HashChainedAuditLog`, `S3WormNotarizer`), `deploy/seccomp/executor-seccomp.json`, and `deploy/terraform/worm_vault/`

## Reporting a Vulnerability

If you discover a policy bypass, cryptographic weakness, TOCTOU race, or container/seccomp escape in CompactionGuard, please submit a private report via GitHub Security Advisories:

- **Preferred Channel:** [https://github.com/jdishongh3/compaction-guard/security/advisories/new](https://github.com/jdishongh3/compaction-guard/security/advisories/new)
- **Target Response:** Initial acknowledgment within **48 hours** and coordinated disclosure upon verified patch release.

Please do not disclose unpatched vulnerabilities in public issues or pull requests.
