---
description: Build, audit, verify 16-vector red-team suite, bench & doctor, and publish TrajectoryGate CompactionGuard v1.0.1 GA to GitHub
---

1. Create isolated Python virtual environment `.venv` and install `.[dev]`.
2. Execute full `pytest -v` test suite (`redteam`, `sidecar`, `executor`, `fuzz`, `forensic`).
3. Execute `compaction-triage doctor --json` and `compaction-triage redteam --json` and verify 16/16 adversarial vectors are mitigated.
4. Verify `compaction-sidecar --check-config`, `compaction-executor --check-config`, `hardened_compaction_harness.py`, and `pipelines/ap_permit_airlock_pipeline.py`.
5. Ensure `README.md`, `CHANGELOG.md`, `docs/CAPABILITIES.md`, and `docs/ARCHITECTURE.md` are staged and committed.
6. Publish standalone repository and tag release under `@jdishongh3` via `scripts/ship_to_github.py` (never inside a monorepo subdirectory).
