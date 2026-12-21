---
description: Build, audit, verify 12-vector red-team suite, and publish TrajectoryGate CompactionGuard to GitHub
---

1. Create isolated Python virtual environment `.venv` and install `.[dev]`.
2. Execute full `pytest -v` test suite (`redteam`, `sidecar`, `executor`, `fuzz`, `forensic`).
3. Execute `compaction-triage redteam --json` and verify 12/12 adversarial vectors are mitigated.
4. Ensure `README.md`, `docs/CAPABILITIES.md`, and `docs/ARCHITECTURE.md` are staged and committed.
5. Publish repository and tag release to GitHub under `@jdishongh3` via `scripts/ship_to_github.py`.
