"""Non-flat structural duplicate-risk estimator for BB V13.2 Android.

Evaluates duplicate risk (`LOW`, `MEDIUM`, `HIGH`) using multiple structural signals:
  - Surface visibility (mobile-only/BFF/specialty routes vs common web paths)
  - Chain complexity (multi-step setup/extract/readback/idempotency vs single GET)
  - APK version-delta freshness
  - Overlap against `known_issues.json` by fingerprint, endpoint template, OR VRT/vuln category

Never promises uniqueness — always labels results clearly as a structural risk estimate.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
NUM_SEG_RE = re.compile(r"(?<=/)\d+(?=/|$)")

COMMON_HIGH_DUP_TRACKS = {
    "generic_manifest_checklist",
    "webview_low_impact",
    "ssl_pinning_absent_only",
    "root_detection_absent_only",
}

COMMON_PUBLIC_PATHS = (
    "/login",
    "/logout",
    "/register",
    "/forgot-password",
    "/reset-password",
    "/profile",
    "/me",
    "/customers",
    "/customers/",
    "/orders/{id}",
    "/users/{id}",
)

MOBILE_SPECIALTY_MARKERS = (
    "/mobile/",
    "-bff/",
    "/bff/",
    "/scanandgo/",
    "/burnpoints",
    "/multi-returns/",
    "/createrma",
    "/post-order",
    "/loyalty/",
    "/rewards/",
    "/points/",
    "/v2/",
    "/v3/",
)


def normalize_endpoint_template(endpoint: str) -> str:
    raw = str(endpoint or "").strip()
    if "://" in raw:
        path = urlparse(raw).path or "/"
    else:
        path = raw.split("?", 1)[0] or "/"
    path = UUID_RE.sub("{uuid}", path)
    path = NUM_SEG_RE.sub("{id}", path)
    return path.lower()


def compute_fingerprint(endpoint: str, track: str, auth_boundary: str = "standard") -> str:
    tpl = normalize_endpoint_template(endpoint)
    raw = f"{tpl}|{track.strip().lower()}|{auth_boundary.strip().lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def load_known_issues(path: Path | None) -> list[dict[str, Any]]:
    if path is None or not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else list(data.get("issues") or [])
    except (OSError, json.JSONDecodeError, AttributeError):
        return []


def _matches_vrt_category(hyp: dict[str, Any], issue: dict[str, Any]) -> bool:
    vrt = str(issue.get("vrt_category") or issue.get("vuln_class") or "").strip().lower()
    if not vrt:
        return False
    haystack = " ".join([
        str(hyp.get("title") or ""),
        str(hyp.get("track") or ""),
        str(hyp.get("rationale") or ""),
        str(hyp.get("vrt_category") or ""),
    ]).lower()
    if vrt in haystack:
        return True
    keywords = [str(k).strip().lower() for k in (issue.get("keywords") or []) if str(k).strip()]
    return bool(keywords and any(kw in haystack for kw in keywords))


def estimate_duplicate_risk(
    hypothesis: dict[str, Any],
    *,
    known_issues_path: Path | None = None,
    delta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Estimate structural duplicate risk without making false uniqueness guarantees."""
    endpoint = str(hypothesis.get("endpoint") or "")
    track = str(hypothesis.get("track") or "cross_tenant_api")
    spec = hypothesis.get("verification_spec") or {}
    oracle_kind = str((hypothesis.get("oracle_result") or {}).get("oracle_kind") or spec.get("kind") or "differential")
    tpl = normalize_endpoint_template(endpoint)
    fp = compute_fingerprint(endpoint, track, oracle_kind)

    score = 52
    factors: list[str] = []

    if track in COMMON_HIGH_DUP_TRACKS:
        score += 40
        factors.append(f"kelas temuan generik berisiko duplikat tinggi ({track})")

    if any(tpl.endswith(p) for p in COMMON_PUBLIC_PATHS):
        score += 20
        factors.append(f"endpoint umum sering diuji pemburu lain ({tpl})")

    if any(m in tpl for m in MOBILE_SPECIALTY_MARKERS):
        score -= 15
        factors.append(f"permukaan mobile/BFF/fitur khusus ({tpl}) cenderung lebih sepi kompetisi web")

    # Multi-step / readback / concurrency complexity lowers duplicate probability
    has_setup = bool(spec.get("setup"))
    has_readback = bool(spec.get("readback")) or oracle_kind == "tenant_write_readback"
    has_concurrency = int((spec.get("probe") or {}).get("concurrency") or 1) > 1
    if has_setup or has_concurrency:
        score -= 18
        factors.append("alur multi-step / idempotency chain lebih jarang diuji scanner 1-request")
    elif has_readback:
        score -= 10
        factors.append("verifikasi mutasi state dengan authoritative readback")

    added_urls = set((delta or {}).get("added_urls") or [])
    added_paths = set((delta or {}).get("added_api_paths") or [])
    is_delta_new = bool(hypothesis.get("is_delta_new")) or (endpoint in added_urls) or (tpl in added_paths)
    if is_delta_new:
        score -= 22
        factors.append("permukaan baru dari APK version-delta (kompetisi awal cenderung lebih rendah)")

    if track in ("third_party_binding", "backend_auth_trust", "workflow_state_integrity"):
        score -= 8
        factors.append(f"jalur lintas batas kepercayaan/state ({track}) spesifik ke arsitektur target")

    matched_known = None
    for issue in load_known_issues(known_issues_path):
        if issue.get("fingerprint") and issue.get("fingerprint") == fp:
            matched_known = issue
            score = 95
            factors.append(f"cocok fingerprint known_issues: {issue.get('title', fp)}")
            break
        issue_tpl = normalize_endpoint_template(str(issue.get("endpoint") or ""))
        if issue_tpl and issue_tpl == tpl and str(issue.get("track") or "").lower() == track.lower():
            matched_known = issue
            score = max(score, 85)
            factors.append(f"endpoint & track sama dengan known_issues: {issue.get('title', issue_tpl)}")
            break
        if _matches_vrt_category(hypothesis, issue):
            matched_known = issue
            score = max(score, 78)
            factors.append(
                f"overlap kategori known_issues ({issue.get('vrt_category') or issue.get('title')}): "
                "wajib fokus ke jalur baru / multi-step di luar pola lama"
            )
            break

    score = max(5, min(98, score))
    if score >= 70:
        level = "HIGH"
    elif score >= 40:
        level = "MEDIUM"
    else:
        level = "LOW"

    return {
        "fingerprint": fp,
        "endpoint_template": tpl,
        "risk_level": level,
        "score": score,
        "matched_known_issue": matched_known,
        "factors": factors or ["tidak ada overlap known_issues; risiko struktural standar"],
        "disclaimer": "Estimasi risiko duplikat struktural berdasarkan fitur teknis & known_issues lokal — bukan jaminan temuan unik di platform bounty.",
    }
