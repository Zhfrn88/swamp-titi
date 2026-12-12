"""Evidence-gated Markdown report generator (`READY` vs `DRAFT`) for BB V13 Android.

Strict invariants:
  - A report is marked `READY` ONLY when `oracle.blockers(hypothesis)` is empty
    (semantic oracle PASS + consistent replay + confirmed readback if state-changing +
    SHA-256 redacted evidence + independent @skeptic APPROVE).
  - Unproven hypotheses, flaky replays, or normal behavior can NEVER be marked `READY`.
  - Reports are never auto-submitted; every report ends with a human review checklist
    and an honest duplicate-risk assessment.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from . import oracle, store


def render_report_markdown(
    hyp: dict[str, Any],
    *,
    require_independent_skeptic: bool = True,
) -> tuple[str, str, list[str]]:
    """Render report Markdown and return (markdown_text, readiness, blockers)."""
    blks = oracle.blockers(hyp, require_independent_skeptic=require_independent_skeptic)
    readiness = "READY" if not blks else "DRAFT"

    ores = hyp.get("oracle_result") or {}
    skeptic = hyp.get("skeptic_review") or {}
    dup = hyp.get("duplicate_risk") or {}
    impact = hyp.get("impact_assessment") or {}
    refs = hyp.get("evidence_refs") or []

    lines: list[str] = [
        f"# {hyp.get('id')} — {hyp.get('title')}",
        "",
        f"- **Readiness**: `{readiness}`",
        f"- **Status**: `{hyp.get('status')}`",
        f"- **Track**: `{hyp.get('track')}`",
        f"- **Endpoint**: `{hyp.get('method', 'GET')} {hyp.get('endpoint', '')}`",
        "",
        "## 1. Ringkasan Verifikasi",
        ores.get("summary") or hyp.get("rationale") or "(belum ada ringkasan verifikasi)",
        "",
        "## 2. Gate Kesiapan Laporan",
    ]

    if not blks:
        lines.append("- Semua gate terpenuhi (`oracle=VERIFIED_FINDING`, `replay_consistent=True`, `readback_confirmed=True`, bukti ter-redaksi ber-SHA256, dan `@skeptic=APPROVE` independen).")
    else:
        lines.append("Laporan ditahan di status **DRAFT** karena blocker berikut belum terpenuhi:")
        for b in blks:
            lines.append(f"- [BLOCKER] {b}")

    lines += [
        "",
        "## 3. Detail Oracle & Replay",
        f"- **Oracle Kind**: `{ores.get('oracle_kind', '-')}`",
        f"- **Verdict**: `{ores.get('verdict', '-')}`",
        f"- **Replay Consistent**: `{ores.get('replay_consistent', False)}`",
        f"- **Readback Required / Confirmed**: `{ores.get('readback_required', False)}` / `{ores.get('readback_confirmed', False)}`",
    ]
    for chk in ores.get("checks") or []:
        mark = "PASS" if chk.get("ok") else "FAIL"
        lines.append(f"  - [{mark}] `{chk.get('step')}`: {chk.get('detail')}")

    lines += [
        "",
        "## 4. Tinjauan Independen (`@skeptic`)",
        f"- **Decision**: `{skeptic.get('decision', 'PENDING')}`",
        f"- **Reviewer Model**: `{skeptic.get('reviewer_model', '-')}` (Verifier: `{skeptic.get('verifier_model', '-')}`)",
        f"- **Independent Model**: `{skeptic.get('independent_model', False)}`",
    ]
    for r in skeptic.get("reasons") or []:
        lines.append(f"  - {r}")

    lines += [
        "",
        "## 5. Penilaian Impact / CVSS & Risiko Duplikat",
        f"- **Severity / CVSS**: `{impact.get('severity', 'UNKNOWN')}` (`{impact.get('cvss_score', '-')}` / 10.0) | Suppressed: `{impact.get('suppress_low_value', False)}`",
        f"- **Impact Primitives**: `{', '.join(impact.get('impact_primitives') or ['-'])}`",
        f"- **Duplicate Risk**: `{dup.get('risk_level', 'UNKNOWN')}` (score: `{dup.get('score', '-')}` / 100)",
        f"- **Fingerprint**: `{dup.get('fingerprint', '-')}` (`{dup.get('endpoint_template', '-')}`)",
    ]
    for f in dup.get("factors") or []:
        lines.append(f"  - {f}")
    if dup.get("disclaimer"):
        lines.append(f"- *Catatan*: {dup['disclaimer']}")

    lines += ["", "## 6. Artefak Bukti Ter-Redaksi (SHA-256)"]
    if not refs:
        lines.append("- (belum ada artefak bukti)")
    else:
        for ref in refs:
            lines.append(f"- `{ref.get('file')}` — sha256: `{ref.get('sha256')}` ({ref.get('bytes', 0)} bytes)")

    lines += [
        "",
        "## 7. Checklist Tinjauan Manusia (Wajib Sebelum Submit)",
        "- [ ] Konfirmasi seluruh host yang diuji masuk scope resmi program.",
        "- [ ] Konfirmasi tidak ada kredensial/PII sensitif bocor di artefak bukti.",
        "- [ ] Verifikasi ulang langkah reproduksi secara manual dengan akun uji yang diizinkan.",
        "- [ ] Keputusan akhir submit berada sepenuhnya di tangan operator (BB V13 tidak melakukan auto-submit).",
        "",
    ]
    return "\n".join(lines), readiness, blks


def generate_reports(
    st: store.EngagementStore,
    *,
    hid: str | None = None,
    require_independent_skeptic: bool = True,
) -> list[dict[str, Any]]:
    """Generate Markdown reports for one hypothesis or all non-deprioritized hypotheses."""
    targets = []
    if hid:
        h = st.load_hypothesis(hid)
        if h is None:
            raise KeyError(f"hipotesis tidak ditemukan: {hid}")
        targets = [h]
    else:
        targets = [
            h for h in st.list_hypotheses()
            if h.get("status") not in (store.STATUS_DEPRIORITIZED, store.STATUS_PENDING)
        ]

    written: list[dict[str, Any]] = []
    for h in targets:
        md, readiness, blks = render_report_markdown(
            h,
            require_independent_skeptic=require_independent_skeptic,
        )
        out_path: Path = st.ep.report_file(h["id"])
        out_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = out_path.with_suffix(".md.tmp")
        tmp.write_text(md, encoding="utf-8")
        os.replace(tmp, out_path)
        written.append({
            "hid": h["id"],
            "status": h.get("status"),
            "readiness": readiness,
            "blockers": blks,
            "path": str(out_path),
        })
    return written
