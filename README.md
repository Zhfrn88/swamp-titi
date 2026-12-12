# Swamp Titi (`BB V13 Android`)

[![CI](https://github.com/Zhfrn88/swamp-titi/actions/workflows/ci.yml/badge.svg)](https://github.com/Zhfrn88/swamp-titi/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Zero Core Dependencies](https://img.shields.io/badge/core%20deps-stdlib%20only-brightgreen.svg)](pyproject.toml)

**Swamp Titi (`BB V13 Android`) is an open-source, OMP-native multi-agent verification framework for investigating Android-to-backend APIs, authorization boundaries, and multi-step business-logic workflows.**

Built with **zero external Python runtime dependencies** (Python 3.11+ standard library), Swamp Titi combines static Android build & version-delta analysis, HAR-grounded API contract extraction, a strict third-party scope firewall, multi-step verification with authoritative state readback, a deterministic semantic oracle, and an independent `@skeptic` audit gate. Every hypothesis is tracked from initial observation through crash-safe checkpoints to an evidence-gated `READY` or `DRAFT` report.

> **Authorized Use Only:** Swamp Titi is designed for pre-release developer QA, internal AppSec verification, academic security research, and explicitly authorized security assessments. It enforces a default-deny Third-Party Scope Firewall, never writes raw credentials to disk, caps opt-in idempotency checks at `concurrency <= 3`, and never auto-submits findings. See [SECURITY.md](SECURITY.md).

[Architecture](#architecture) · [5-Role Multi-Agent Workflow](#5-role-multi-agent-workflow) · [Hard Safety Invariants](#hard-safety-invariants) · [Quick Start](#quick-start) · [Full Requirements](REQUIREMENTS.md) · [Interactive OMP Cockpit](#interactive-omp-cockpit) · [Offline CLI Utilities](#offline-cli-utilities) · [Verification Lab & Tests](#verification-lab--tests) · [Roadmap](#roadmap)

---

## Why Swamp Titi Exists

Modern Android security and QA teams hit a gap between two extremes:

1. **Static mobile checklists** flag surface-level manifest issues (`allowBackup`, missing SSL pinning, generic WebView flags) while missing backend cross-tenant authorization flaws, token/SSO trust-boundary bugs, and multi-step workflow state defects.
2. **Unstructured AI agents** lose state across long sessions, treat `HTTP 200 OK` as proof without verifying ownership or persisted state, leak test credentials into logs, or send requests to observed third-party SaaS hosts.

Swamp Titi answers a concrete verification question for every hypothesis: **which actor was allowed to read or mutate which record, did the server actually commit the state change on authoritative readback, and does an independent model agree with the redacted SHA-256 evidence?**

---

## Architecture

```mermaid
flowchart TB
  subgraph CP["Control Plane (OMP Interactive Cockpit + Headless CLI)"]
    CLI["bb android -omp / --headless / --resume"]
    EXT["omp_ext/bbv13.ts<br/>/bb-models · /bb-probe · /bb-roles · /bb-assign<br/>/bb-scope · /bb-preflight · /bb-contracts<br/>/bb-status · /bb-run · /bb-skeptic · /bb-pause · /bb-doctor"]
    ROLES["5 Specialist Roles (.omp/agents/)<br/>@orchestrator · @analyst · @collector · @verifier · @skeptic"]
    CLI --> EXT --> ROLES
  end

  subgraph ING["Static & Dynamic Android Ingestion"]
    APK["bbv13/apk_index.py + apk_delta.py<br/>Split APK · AXML · DEX · jadx (rc=1 safe)<br/>Flutter libapp.so · Version Delta"]
    SEAM["bbv13/seam_extract.py + dedup.py<br/>Trust-Seam Scoring · Noise Deprioritization<br/>Non-Flat Duplicate-Risk + known_issues VRT"]
    TRAF["bbv13/traffic.py + contracts.py + device.py + frida_obs.py<br/>HAR -> Exact API Contracts & Chronological Flows<br/>Cross-Platform argv-only ADB · Redacted Telemetry"]
  end

  subgraph VER["Scope-Guarded Verification & Proof Gate"]
    PF["bbv13/preflight.py<br/>Origin Reachability (Akamai/Cloudflare/CloudFront) & ENV Check"]
    GRD["bbv13/scope.py + guard.py + redact.py<br/>3P Firewall · Private-IP & DNS Rebinding Guard<br/>No Cross-Origin Redirects · Rate Limit · Redaction"]
    VRF["bbv13/verifier.py + oracle.py<br/>setup -> extract -> {{var}} -> baseline -> probe (conc<=3)<br/>replay -> readback -> Deterministic Semantic Oracle"]
    ORC["bbv13/orchestrator.py + store.py + report.py<br/>Priority Queue · Auto-Pivot · Auto-Prune · Atomic Checkpoint<br/>Independent @skeptic Gate -> READY / DRAFT Markdown"]
    PF --> GRD --> VRF --> ORC
  end

  subgraph PUB["Offline Utilities & Calibrated Local Lab"]
    CLI2["swamp_titi/ (Offline CLI)<br/>index · diff · evidence redact · evidence check"]
    LAB["lab_v13/ + tests/ (19 Automated Tests)<br/>127.0.0.1 Multi-Tenant QA Fixture Server & APK Builder"]
  end

  ROLES --> ING
  ROLES --> VER
  ING --> VER
  VER -. verified by .-> LAB
```

![Swamp Titi dual workflow diagram](docs/images/workflow.png)

---

## 5-Role Multi-Agent Workflow

All five specialist roles are defined in [`.omp/agents/`](.omp/agents/) and coordinated through [`bbv13/orchestrator.py`](bbv13/orchestrator.py) and [`prompts/orchestrator_append.md`](prompts/orchestrator_append.md):

| Role | Module / Definition | Responsibility |
| --- | --- | --- |
| **`@orchestrator`** | [`.omp/agents/orchestrator.md`](.omp/agents/orchestrator.md) · [`bbv13/orchestrator.py`](bbv13/orchestrator.py) | Manages the priority queue across 5 tracks (`backend_auth_trust`, `cross_tenant_api`, `third_party_binding`, `workflow_state_integrity`, `apk_version_delta`), auto-pivots on `NORMAL_BEHAVIOR` (including optional `on_normal_pivot` follow-ups), auto-prunes after `max_attempts_per_hypothesis`, and writes atomic checkpoints for `--resume`. |
| **`@analyst`** | [`.omp/agents/analyst.md`](.omp/agents/analyst.md) · [`bbv13/apk_index.py`](bbv13/apk_index.py) · [`bbv13/apk_delta.py`](bbv13/apk_delta.py) · [`bbv13/seam_extract.py`](bbv13/seam_extract.py) | Indexes single APKs or Split-APK directories (binary AXML, DEX strings, Flutter `libapp.so`, optional `jadx` partial `rc=1` handling), computes old-vs-new release deltas, extracts backend/auth/tenant trust seams, and deprioritizes generic checklist/WebView noise (`LOW_VALUE_DEPRIORITIZED`). |
| **`@collector`** | [`.omp/agents/collector.md`](.omp/agents/collector.md) · [`bbv13/traffic.py`](bbv13/traffic.py) · [`bbv13/contracts.py`](bbv13/contracts.py) · [`bbv13/device.py`](bbv13/device.py) · [`bbv13/frida_obs.py`](bbv13/frida_obs.py) | Imports scoped `.har` captures, builds redacted `traffic/contracts.json` (required custom headers, JSONPointer schemas, object ID producers/consumers, chronological flows), runs cross-platform argv-only ADB operations, and optionally captures redacted OkHttp header telemetry. |
| **`@verifier`** | [`.omp/agents/verifier.md`](.omp/agents/verifier.md) · [`bbv13/verifier.py`](bbv13/verifier.py) · [`bbv13/oracle.py`](bbv13/oracle.py) | Executes structured multi-step specs through `GuardedClient`: `setup` chaining with `extract` (JSONPointer, `header:<Name>`, `regex:<pattern>`), fail-fast `{{var}}` / `{{ENV:NAME}}` template resolution, `baseline`, `probe` (single or controlled opt-in `concurrency <= 3`), clean `replay`, and authoritative `readback`, then evaluates via the deterministic semantic oracle. |
| **`@skeptic`** | [`.omp/agents/skeptic.md`](.omp/agents/skeptic.md) · [`bbv13/orchestrator.py`](bbv13/orchestrator.py) · [`bbv13/dedup.py`](bbv13/dedup.py) | Runs an independent verification audit (`skeptic_model != verifier_model` enforced whenever >=2 models exist; deterministic local audit by default, optional `--live` LLM review). Scores structural duplicate risk against `known_issues.json` without false uniqueness guarantees. |

### Hypothesis State Machine

Every hypothesis in `engagements/<slug>/hypotheses/H-XXX.json` follows a strict lifecycle:

```text
PENDING -> IN_PROGRESS -> VERIFIED_FINDING  (oracle PASS + replay + readback + SHA-256 evidence)
                       -> NORMAL_BEHAVIOR   (401/403/404 or safe baseline -> auto-pivot + advisory lessons.json)
                       -> HYPOTHESIS        (flaky replay or unconfirmed readback -> blocked from READY)
                       -> INCONCLUSIVE      (missing precondition, template error, or budget/network error)
                       -> PRUNED            (unproven after max_attempts_per_hypothesis)
                       -> BLOCKED_SCOPE     (rejected by Third-Party Scope Firewall before any socket I/O)
```

---

## Hard Safety Invariants

These invariants are enforced in code and covered by automated unit and E2E tests:

1. **Zero-Bypass Scope & Third-Party Firewall ([`bbv13/scope.py`](bbv13/scope.py), [`bbv13/guard.py`](bbv13/guard.py)):**
   - Every live HTTP request passes through `GuardedClient`.
   - Unlisted external/SaaS origins observed in APKs or HAR captures are classified `THIRD_PARTY_OBSERVED` and blocked by default until explicitly authorized by the operator.
   - Loopback, RFC1918, link-local, and `.local`/`.internal` hosts — including DNS rebinding resolutions — are blocked unless `allow_private_lab=True`.
   - HTTP redirects are never auto-followed cross-origin (`_NoRedirectHandler`).
   - Per-hypothesis request budgets (`max_requests_per_hypothesis`) and rate-limit intervals (`min_interval_ms`) are enforced automatically.
2. **Zero Raw Secrets on Disk ([`bbv13/redact.py`](bbv13/redact.py), [`scripts/save_session.py`](scripts/save_session.py)):**
   - Test credentials are resolved strictly from environment variables via `headers_env` / `vars_env`.
   - Authorization headers, Bearer/JWT tokens, cookies, API keys, and AWS keys are redacted before any evidence file, contract, or audit log is written, and every artifact is recorded in a SHA-256 `manifest.json`.
3. **Deterministic Proof Gate (`READY` vs `DRAFT`) ([`bbv13/oracle.py`](bbv13/oracle.py), [`bbv13/report.py`](bbv13/report.py)):**
   - A report is marked `READY` **only** when `oracle.blockers(hypothesis)` is empty: `VERIFIED_FINDING` verdict, `replay_consistent=True`, `readback_confirmed=True` (for state mutations), SHA-256 redacted evidence present, and independent `@skeptic` `APPROVE`.
   - Unproven hypotheses, flaky replays, or missing readbacks remain `DRAFT` with explicit `[BLOCKER]` entries. Reports are never auto-submitted.
4. **Crash-Safe Atomic Persistence ([`bbv13/store.py`](bbv13/store.py)):**
   - Engagement state (`state.json`), hypotheses, evidence manifests, and contracts use temp-file + `os.replace` writes. Interrupted `IN_PROGRESS` hypotheses are recovered safely on `--resume`, and dangling OMP error turns are trimmed cleanly with backup via `repair_session_tail`.

---

## Quick Start

Requires **Python 3.11+** (no `pip` runtime dependencies required for core). See **[REQUIREMENTS.md](REQUIREMENTS.md)** and **[requirements.txt](requirements.txt)** for full Android tooling setup (`jadx`, `apktool`, `aapt2`, `adb`, `mitmdump`, `frida`, `omp`).

```bash
git clone https://github.com/Zhfrn88/swamp-titi.git
cd swamp-titi

# Install full optional Python dynamic tools + register global `bb` & `swamp-titi` CLI
pip install -r requirements.txt
pip install --no-build-isolation -e .

# Windows full external Android tools (Java, JADX, Apktool, ADB, mitmproxy, Frida)
powershell -ExecutionPolicy Bypass -File .\scripts\install-windows-tools.ps1 -All

# 1. Run the verification suite against the local calibrated 127.0.0.1 lab
python -W error::ResourceWarning -m unittest discover -s tests -v

# 2. Check local Android/OMP toolchain readiness
python bb doctor
```

### Standard Authorized Engagement Flow

```bash
# 1. Initialize explicit target scope (creates engagements/<slug>/scope.json & accounts.env.template)
bb internal scope --project my-target init \
  --origin https://staging-api.example.test \
  --package com.example.myapp

# 2. Run 10-second preflight check (detects Akamai/Cloudflare/CloudFront geo-blocks & missing auth ENV vars)
bb internal preflight --project my-target

# 3. Index current APK (or Split-APK folder) and optionally diff against a previous release
bb internal index --project my-target --apk ./v1.apk --previous
bb internal index --project my-target --apk ./v2_splits/
bb internal delta --project my-target \
  --old engagements/my-target/apk/previous/index.json \
  --new engagements/my-target/apk/current/index.json
bb internal seams --project my-target

# 4. Ground real API contracts & chronological ID flows from a scoped .har capture
bb internal contracts --project my-target --har ./qa_capture.har

# 5. Run interactive OMP cockpit OR headless autonomous orchestrator + READY/DRAFT report gate
bb android -omp --project my-target --apk ./v2_splits/ --apk-old ./v1.apk
# or headless CI/CD run:
bb android --headless --project my-target --resume
```

---

## Interactive OMP Cockpit

When launched via `bb android -omp`, Swamp Titi loads [`omp_ext/bbv13.ts`](omp_ext/bbv13.ts) and persists role assignments in `~/.bbv13/config.json` (synced to `.omp/config.yml`, see [`.omp/config.example.yml`](.omp/config.example.yml)):

| Slash Command | Purpose |
| --- | --- |
| `/bb-models [query]` | Inspect live models from `omp models --json` |
| `/bb-probe [selector...]` | Live-probe configured models for connectivity, quota, and JSON compliance |
| `/bb-roles [role=query \| preset balanced\|free-fast\|single]` | Assign and persist models for `orchestrator`, `analyst`, `collector`, `verifier`, `skeptic` (enforcing `skeptic != verifier` across gateways when >=2 models exist) |
| `/bb-assign [workers=N \| attempts=N \| tracks=a,b \| independent=true\|false]` | Configure task priorities, attempt limits, and skeptic independence |
| `/bb-scope [show \| init --origin URL \| allow-origin URL \| deny-origin URL]` | Inspect or update authorized origins and the Third-Party Scope Firewall |
| `/bb-preflight` | Run 10-second origin reachability and test-account ENV readiness check |
| `/bb-contracts --har <path>` | Extract redacted API contracts, ID pointers, and chronological flows from a `.har` file |
| `/bb-status` | Inspect checkpoint phase, hypothesis queue, verdicts, and report readiness |
| `/bb-run [--max-steps N] [--resume]` | Execute the autonomous orchestrator loop |
| `/bb-skeptic --hypothesis H-XXX [--live]` | Run deterministic or live-LLM independent `@skeptic` audit |
| `/bb-pause [note]` | Save an atomic `PAUSED` checkpoint for safe `--resume` |
| `/bb-doctor` | Check Android SDK, `jadx`, `mitmdump`, `frida`, ADB devices, and OMP readiness |

---

## Offline CLI Utilities (`swamp_titi`)

For standalone offline APK comparison and evidence integrity checks without running the orchestrator:

```bash
# Index and compare two Android builds offline
python -m swamp_titi index builds/old.apk out/old
python -m swamp_titi index builds/new.apk out/new
python -m swamp_titi diff out/old/index.json out/new/index.json

# Run the reproducible synthetic APK release-diff fixture
python example.py

# Redact recognized credentials from JSON and verify SHA-256 evidence manifests
python -m swamp_titi.evidence redact examples/evidence/input.json
python -m swamp_titi.evidence check examples/evidence/manifest.json
```

### Recorded Offline Outputs
- **Packaged Android app:** An offline run on Binary Eye 1.27.1 (version code 63) indexed `de.markusfisch.android.binaryeye` and returned **6 permissions, 5 components, and 1,013 class entries** with input SHA-256 provenance. ([`examples/binaryeye-summary.json`](examples/binaryeye-summary.json))
- **Reproducible release diff:** [`example.py`](example.py) generates and diffs two APK fixtures (`v1.1` vs `v1.2`), isolating `added_permissions` (`android.permission.CAMERA`) while keeping `has_backend_delta: false`. ([`examples/release-diff.json`](examples/release-diff.json))

---

## Verification Lab & Tests

[`lab_v13/server.py`](lab_v13/server.py) provides a self-contained, local-only (`127.0.0.1`) multi-tenant QA server that deterministically tests every claim made by this framework. Running the test suite verifies **19 test cases** across 5 suites in ~4 seconds with zero external dependencies:

- **Cross-tenant read (TP):** Account A reads Account B's invoice with canary verification + clean replay -> `VERIFIED_FINDING` -> `READY`.
- **Cross-tenant write + authoritative readback (TP):** Account A mutates Account B's order; Account B readback proves persisted mutation -> `VERIFIED_FINDING` -> `READY`. (And a paired regression test confirms a `200 OK` write without persisted readback stays `HYPOTHESIS` / `DRAFT`.)
- **Mobile identity trust-claim differential (TP):** Elevated scope via unverified client header -> `VERIFIED_FINDING` -> `READY`.
- **Safe public `200 OK` & enforced `403` (TN):** Classified `NORMAL_BEHAVIOR`, triggers automatic pivot, records advisory entry in `lessons.json`.
- **Flaky replay (Hypothesis-only):** Odd hit `200`, even replay `403` -> held as `HYPOTHESIS`, pruned after max attempts, blocked from `READY`.
- **Multi-step `setup -> extract -> {{var}} -> probe -> readback` chaining:** Dynamic `createOrder -> initiatePayment` with fail-fast rejection of unresolved `{{...}}` templates before socket I/O.
- **Controlled idempotency (`concurrency <= 3`):** 2-request `burnpoints` check + hard rejection of `concurrency > 3`.
- **Flutter `libapp.so` & partial `jadx` (`rc=1`) extraction:** Auto-extracts URLs/API paths from native Dart AOT binaries and retains partial Java sources when `jadx` exits `1`.
- **Third-Party Scope Firewall, Private-IP/DNS-Rebinding Block, Preflight Akamai Geo-Block Detection, Non-Flat Dedup & VRT Matching, Independent Skeptic Gate, and Crash-Safe Resume.**

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the complete module-by-module technical specification.

---

## Repository Layout

```text
bbv13/              Core V13.2 engine (25 stdlib-only Python modules)
swamp_titi/         Standalone offline APK diff & evidence integrity CLI
omp_ext/bbv13.ts    Interactive OMP terminal extension (12 slash commands)
.omp/agents/        Specialist role definitions (@orchestrator, @analyst, @collector, @verifier, @skeptic)
prompts/            Orchestrator system-prompt protocol
lab_v13/            Local 127.0.0.1 calibrated QA server & deterministic APK fixture generator
tests/              19 unit, CLI pipeline, and end-to-end integration tests
scripts/            Zero-leak local session credential helper & optional Windows tooling installer
examples/           Recorded offline inventory, release diff, and SHA-256 evidence fixtures
docs/               Architecture reference and workflow diagram
```

---

## Roadmap (Planned V14 Enhancements)

The following extensions are tracked for future development and are **not** yet shipped in V13.2:

- **Idempotent SQLite Dual-Graph (`bbv13/graph.py`):** Materialize canonical engagement JSON into linked *Mobile Asset Graph* ($G_A$) and *Verification Exploration Graph* ($G_E$) tables with automated `PRODUCES_ID -> CONSUMES_ID` chain discovery.
- **Read-Only Local Visual Radar (`bbv13/ui.py`):** `127.0.0.1`-only `GET`-only observability viewer for asset graphs, exploration state, and scope firewall audit logs.
- **SARIF 2.1.0 Export & CI Gate (`bbv13/sarif.py`):** Emit `READY` findings to GitHub Code Scanning with `--fail-on-ready`.
- **Quantitative Benchmark & Ablation Suite (`benchmark/`):** Reproducible Precision/Recall/F1/FPR ablation reports comparing naive status checks vs. full semantic oracle + independent skeptic gating.

---

## Contributing & License

Contributions that preserve the safety invariants and zero-dependency core are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).

Licensed under the [MIT License](LICENSE) · Maintained by [Zhfrn88](https://github.com/Zhfrn88).
