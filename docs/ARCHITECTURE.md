# Swamp Titi (`BB V13 Android`) — Architecture Reference

This document describes the **implemented V13.2 architecture** in this repository. Every module listed below exists in `bbv13/`, `swamp_titi/`, `omp_ext/`, `.omp/agents/`, `lab_v13/`, and `tests/`.

---

## 1. Design Goals & Non-Negotiable Invariants

1. **Zero external Python dependencies:** Core modules rely exclusively on Python 3.11+ stdlib (`argparse`, `concurrent.futures`, `dataclasses`, `hashlib`, `http.server`, `ipaddress`, `json`, `os`, `re`, `socket`, `subprocess`, `urllib`, `zipfile`).
2. **OMP as single interactive control plane:** `bb android -omp` launches an interactive OMP session with `omp_ext/bbv13.ts` and `.omp/agents/*.md`, while `bb android --headless` runs the same orchestrator and report gate in non-interactive CI/CD mode.
3. **Zero-bypass scope enforcement:** Every live HTTP check routes through `bbv13/guard.py` (`GuardedClient`) governed by `bbv13/scope.py` (`ScopePolicy`).
4. **Zero raw secrets on disk:** Credentials are read exclusively from environment variables (`headers_env` / `vars_env`) and scrubbed through `bbv13/redact.py` before any file write.
5. **Deterministic proof gate:** No finding can enter `READY` status unless `oracle.blockers(hypothesis)` returns an empty list.

---

## 2. Module Inventory (`bbv13/`)

### Control Plane, Configuration & Diagnostics
- [`bbv13/cli.py`](../bbv13/cli.py): Primary CLI (`bb android -omp`, `bb android --headless`, `bb doctor`, and 17 `bb internal <subcmd>` handlers invoked by OMP slash commands and agents).
- [`bbv13/launcher.py`](../bbv13/launcher.py): Bootstraps `~/.bbv13/config.json` from live `omp models --json`, synchronizes `.omp/config.yml` and per-engagement `omp-overlay.yml`, repairs dangling `stopReason=error` session tails (`repair_session_tail`) before `--restore`, and launches OMP.
- [`bbv13/config.py`](../bbv13/config.py): Persistent 5-role configuration (`orchestrator`, `analyst`, `collector`, `verifier`, `skeptic`), task tracks, deprioritized noise classes, and automatic cross-gateway skeptic independence (`enforce_independent_skeptic`).
- [`bbv13/discovery.py`](../bbv13/discovery.py): Live OMP model catalog query, ranking, and preset resolution (`balanced`, `free-fast`, `single`).
- [`bbv13/llm.py`](../bbv13/llm.py): Headless OMP JSON client with tolerant fenced/multiline JSON extraction and live model connectivity/quota probing (`probe-models`).
- [`bbv13/doctor.py`](../bbv13/doctor.py): Cross-platform readiness check for Python, Android SDK (`adb`), `jadx`, `mitmdump`, `frida`, and OMP.
- [`bbv13/paths.py`](../bbv13/paths.py): Canonical engagement directory layout (`engagements/<slug>/`) with slug validation.

### Scope Firewall, Redaction & Canonical Store
- [`bbv13/scope.py`](../bbv13/scope.py): `ScopePolicy` classifying every URL into `IN_SCOPE_TARGET`, `THIRD_PARTY_OBSERVED`, or `DENIED` (including wildcard origin matching, explicit denies, and private/loopback/local host detection).
- [`bbv13/guard.py`](../bbv13/guard.py): `GuardedClient` enforcing `ScopePolicy`, DNS-rebinding private-IP checks (`_check_dns_not_private`), no auto-redirect following (`_NoRedirectHandler`), per-hypothesis request budgets (`BudgetExceededError`), minimum inter-request delay, and automatic request/response redaction + JSONL audit logging.
- [`bbv13/redact.py`](../bbv13/redact.py): Header and body scrubbing for `Authorization`, `Cookie`, `Set-Cookie`, API keys, Bearer/JWT tokens, AWS access keys, and caller-supplied runtime secrets.
- [`bbv13/store.py`](../bbv13/store.py): Atomic JSON persistence (`temp` + `os.replace`), hypothesis CRUD, crash-recovery of `IN_PROGRESS` items (`recover_in_progress`), and SHA-256 evidence + `manifest.json` writer.
- [`bbv13/preflight.py`](../bbv13/preflight.py): Fast 1-request-per-origin reachability check detecting Akamai (`AkamaiGHost`), Cloudflare (`cf-mitigated`), and CloudFront geo-blocks plus configured account ENV presence checks.

### Static Android Analysis, Version Delta & Seam Extraction
- [`bbv13/apk_index.py`](../bbv13/apk_index.py): Indexes single APKs and Split-APK directories (`base.apk` first). Parses binary AXML `AndroidManifest.xml`, DEX string pools, Flutter Dart AOT `libapp.so` strings/paths, SDK fingerprints, and optional `jadx` decompilation (safely retaining partial Java output when `jadx` exits `rc=1`).
- [`bbv13/apk_delta.py`](../bbv13/apk_delta.py): Computes structural diffs between previous and current APK indices (`added_permissions`, `newly_exported_components`, `added_urls`, `added_api_paths`, `added_sdks`, `has_backend_delta`).
- [`bbv13/seam_extract.py`](../bbv13/seam_extract.py): Extracts Retrofit annotations (`@GET`/`@POST`/`@PUT`/`@PATCH`/`@DELETE`, `@Header`) and classifies endpoints into priority tracks while tagging generic manifest checklists and standalone WebView items as `LOW_VALUE_DEPRIORITIZED`.
- [`bbv13/dedup.py`](../bbv13/dedup.py): Non-flat structural duplicate-risk scorer (`LOW`/`MEDIUM`/`HIGH`, `5..98`) weighing mobile/BFF specialty paths, multi-step/readback/concurrency complexity, APK delta freshness, and overlap against `known_issues.json` (by fingerprint, endpoint template, or VRT category).

### Dynamic Collection & HAR Contracts
- [`bbv13/traffic.py`](../bbv13/traffic.py): Scoped `.har` importer correlating live endpoints against static API maps while segregating external hosts into `THIRD_PARTY_OBSERVED`.
- [`bbv13/contracts.py`](../bbv13/contracts.py): Converts `.har` recordings into redacted `traffic/contracts.json` containing normalized path templates, non-sensitive custom headers, auth header names, request/response RFC 6901 JSONPointer schemas, object ID pointers (`produces_ids` / `consumes_ids`), and chronological flow sequences.
- [`bbv13/device.py`](../bbv13/device.py): Cross-platform argv-only ADB controller (no shell interpolation), Split-APK pull support, and normalized primitive/typed intent extras.
- [`bbv13/frida_obs.py`](../bbv13/frida_obs.py): Optional short-lived OkHttp header/URL telemetry capture with sensitive header values masked in-process before emission.

### Multi-Step Verifier, Semantic Oracle, Orchestrator & Reporting
- [`bbv13/verifier.py`](../bbv13/verifier.py):
  - Multi-step `setup` chaining with `extract` (`JSONPointer`, `header:<Name>`, `regex:<pattern>`).
  - Recursive template interpolation (`{{var}}`, `{{ENV:NAME}}`) with fail-fast `ValueError` before any network I/O if a variable is unresolved.
  - Controlled opt-in concurrent probes (`2 <= concurrency <= 3`) strictly capped at `MAX_CONCURRENCY = 3` and routed through `GuardedClient`.
  - Advisory `lessons.json` recording on `NORMAL_BEHAVIOR`.
- [`bbv13/oracle.py`](../bbv13/oracle.py):
  - Supports `tenant_read`, `tenant_write_readback`, `token_trust_diff`, `role_escalation`, and `differential`.
  - Assertion primitives: `status_in`, `status_not_in`, `json_pointer_equals`, `json_pointer_not_equals`, `json_pointer_contains`, `json_pointer_exists`, `body_contains`, `body_regex`, `header_equals`.
  - Enforces replay consistency and authoritative readback; computes `blockers()` for the `READY` gate.
- [`bbv13/orchestrator.py`](../bbv13/orchestrator.py):
  - Priority-sorted loop (`priority DESC, attempts ASC, id ASC`) excluding deprioritized noise.
  - Automatic pivot on `NORMAL_BEHAVIOR` (with optional `on_normal_pivot` follow-up hypothesis enqueue).
  - Automatic pruning (`PRUNED`) after `max_attempts_per_hypothesis`.
  - Independent `@skeptic` audit (`default_deterministic_skeptic` or `omp_llm_skeptic`).
- [`bbv13/report.py`](../bbv13/report.py): Atomic Markdown report writer emitting `READY` (zero blockers) or `DRAFT` (explicit `[BLOCKER]` list), evidence SHA-256 hashes, structural duplicate-risk disclaimer, and a mandatory human review checklist.

---

## 3. Canonical Engagement Layout (`engagements/<slug>/`)

Runtime engagements are gitignored by default and follow a fixed, crash-safe directory layout:

```text
engagements/<slug>/
├── scope.json                 Explicit authorized origins, packages, 3P observed hosts, budgets
├── accounts.env.template      Safe ENV variable template (never stores raw secrets)
├── known_issues.json          Optional local known-issues list for VRT/template dedup scoring
├── state.json                 Atomic orchestrator checkpoint (phase, steps, pivots, pruned)
├── preflight.json             Latest origin reachability & ENV readiness report
├── lessons.json               Advisory log of confirmed NORMAL_BEHAVIOR endpoints
├── audit.jsonl                Append-only redacted HTTP & scope-block audit log
├── apk/
│   ├── previous/index.json    Optional baseline build inventory
│   ├── current/index.json     Current APK / Split-APK / Flutter inventory
│   ├── delta.json             Structural release diff (previous -> current)
│   └── seams.json             Prioritized trust seams & deprioritized noise
├── traffic/
│   ├── endpoints_live.json    Redacted HAR endpoints correlated with static routes
│   └── contracts.json         Exact headers, JSONPointer schemas & chronological flows
├── hypotheses/H-XXX.json      Individual hypothesis spec, oracle verdict, skeptic review, blockers
├── evidence/H-XXX/            Redacted request/response artifacts + SHA-256 manifest.json
├── reports/H-XXX.md           Evidence-gated READY or DRAFT Markdown report
└── sessions/                  OMP interactive session transcripts for --resume
```
