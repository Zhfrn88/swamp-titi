# Contributing to Swamp Titi (`BB V13 Android`)

Contributions, bug reports, and research extensions are welcome!

## Development Setup

Swamp Titi requires **Python 3.11+** and has **zero external Python runtime dependencies**.

```bash
git clone https://github.com/Zhfrn88/swamp-titi.git
cd swamp-titi
pip install -e .
```

### Running the Test Suite

Always run the full suite with `ResourceWarning` promoted to an error before opening a pull request:

```bash
python -W error::ResourceWarning -m unittest discover -s tests -v
python example.py
python -m swamp_titi.evidence check examples/evidence/manifest.json
```

## Non-Negotiable Invariants

Every pull request must preserve these core architectural guarantees:

1. **Zero core external dependencies:** Keep `bbv13/` and `swamp_titi/` runnable on Python 3.11+ stdlib only.
2. **Scope Firewall integrity:** Never bypass `GuardedClient`, `ScopePolicy`, private-IP/DNS-rebinding guards, or `_NoRedirectHandler`.
3. **Zero raw secrets on disk:** Never commit engagement files, `.har` captures, `.apk` binaries, tokens, or personal gateway configs. All credentials must flow through `headers_env` / `vars_env` and `bbv13/redact.py`.
4. **Deterministic `READY` gate:** Do not weaken `oracle.blockers()`, replay consistency, authoritative readback checks, or `skeptic != verifier` independence.
5. **Cross-platform argv safety:** Use `subprocess.run([...])` with explicit argument lists — never shell interpolation (`shell=True` or `bash -lc`).
6. **Anti-goals:** Do not add volumetric brute-force scanners, auto-submission integrations, or mandatory heavy infrastructure (Docker/Postgres/Redis) for core execution.

## Good Areas to Contribute

- **V14 Dual-Graph Memory (`bbv13/graph.py`):** Idempotent SQLite WAL projection of canonical engagement artifacts into Mobile Asset Graph ($G_A$) and Verification Exploration Graph ($G_E$).
- **SARIF 2.1.0 Exporter (`bbv13/sarif.py`):** Export `READY` findings for GitHub Code Scanning / pre-release CI gates.
- **Additional Android framework parsers:** React Native Hermes bundle route hints, gRPC `.proto`/descriptor hints, and additional calibrated `lab_v13` regression scenarios.
- **Cross-platform CI & packaging improvements.**
