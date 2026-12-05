# Security Policy & Authorized Use Boundary

## Authorized Use Only

Swamp Titi (`BB V13 Android`) is strictly designed for:

- Pre-release Android QA and AppSec verification against staging/UAT environments you own,
- Internal authorized security engineering assessments,
- Reproducible academic security research against local test labs (`lab_v13/`), and
- Explicitly authorized security assessments conducted strictly within written program scope.

Users are solely responsible for obtaining explicit authorization before running any network request against non-local targets.

## Built-In Safety Controls

Swamp Titi enforces the following safeguards in code rather than relying on prompts alone:

1. **Default-Deny Third-Party Scope Firewall (`bbv13/scope.py`, `bbv13/guard.py`):**
   - Origins discovered in APKs or HAR captures are recorded as `THIRD_PARTY_OBSERVED` and blocked by default.
   - Loopback, RFC1918, link-local, `.local`, and `.internal` hosts — including DNS rebinding resolutions — are blocked unless `allow_private_lab=True` is explicitly set for local lab testing.
   - Cross-origin HTTP redirects are never auto-followed.
2. **Non-Volumetric Execution:**
   - Per-hypothesis request budgets (`max_requests_per_hypothesis`) and minimum intervals (`min_interval_ms`) are enforced by `GuardedClient`.
   - Controlled idempotency probes are hard-capped at `concurrency <= 3`.
   - Volumetric scanners and brute-force tools are explicit anti-goals of this project.
3. **Zero Raw Secrets on Disk (`bbv13/redact.py`, `scripts/save_session.py`):**
   - Test credentials are resolved exclusively from environment variables (`headers_env` / `vars_env`).
   - Authorization tokens, JWTs, cookies, API keys, and AWS keys are redacted before any artifact is written to disk.
4. **Human-in-the-Loop Reporting (`bbv13/report.py`):**
   - Swamp Titi never auto-submits reports to external platforms. Every generated report includes a mandatory manual review checklist.

## Reporting a Vulnerability in Swamp Titi

If you discover a security bug in Swamp Titi itself — such as a Scope Firewall bypass, DNS-rebinding bypass, credential redaction leak, command injection in ADB/Frida/OMP wrappers, or path traversal in engagement/evidence handling:

1. **Do not** open a public issue with exploit details before a fix is ready.
2. Report it privately via GitHub Security Advisories on [`Zhfrn88/swamp-titi`](https://github.com/Zhfrn88/swamp-titi/security/advisories).
3. Include a minimal reproduction (ideally as a unit test against `tests/` or `lab_v13/`) and the affected module/line.

We aim to acknowledge reports within 72 hours and ship a verified fix with a regression test.
