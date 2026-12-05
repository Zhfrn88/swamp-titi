# BB V13 Android Workspace

This repository hosts **BB V13 Android**, an OMP-native authorized Android backend/API and trust-boundary verification framework.

## Architecture & Roles
- `@orchestrator`: Scope understanding, hypothesis queue prioritization, pivoting on normal behavior, pruning unproductive paths, checkpointing.
- `@analyst`: Split-APK and version-delta indexing, Retrofit/OkHttp/GraphQL/gRPC route extraction, auth & third-party trust-seam mapping.
- `@collector`: Authorized ADB/emulator control, scoped HTTPS/HAR traffic capture & correlation, optional runtime header telemetry.
- `@verifier`: Scope-guarded A/B differential checks, cross-tenant authorization verification, authoritative state-change readback.
- `@skeptic`: Independent verification audit (different model from `@verifier` whenever >=2 models exist), false-positive filtering, duplicate-risk scoring.

## Hard Rules
1. All live HTTP checks MUST pass through `bbv13/guard.py` (`ScopePolicy` + `THIRD_PARTY_OBSERVED` firewall + private-IP protection + redaction).
2. All engagement state lives canonically under `engagements/<slug>/` (`scope.json`, `state.json`, `apk/`, `traffic/`, `hypotheses/`, `evidence/`, `reports/`).
3. Never write raw credentials to disk; resolve via `headers_env` only.
4. Never mark a report `READY` if any `oracle.blockers()` check fails.
