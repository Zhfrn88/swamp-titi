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


LOW_VALUE_IMPACT_PATTERNS = (
    "missing security header",
    "x-frame-options",
    "content-security-policy",
    "strict-transport-security",
    "ssl pinning",
    "root detection",
    "cleartext",
    "clickjacking",
    "autocomplete",
    "self-xss",
    "version disclosure",
    "banner disclosure",
)


def assess_impact_and_cvss(
    hypothesis: dict[str, Any],
    *,
    oracle_result: dict[str, Any] | None = None,
    min_cvss_for_ready: float = 4.0,
) -> dict[str, Any]:
    """Assess real security impact primitives and CVSS-like severity to filter out low-CVSS noise.

    Ensures critical auth/logic/injection flaws on common endpoints (e.g. /login) are NOT
    misclassified as low-value, while info-level/header/generic-noise findings are suppressed.
    """
    track = str(hypothesis.get("track") or "").lower()
    title = str(hypothesis.get("title") or "").lower()
    rationale = str(hypothesis.get("rationale") or "").lower()
    spec = hypothesis.get("verification_spec") or {}
    ores = oracle_result or hypothesis.get("oracle_result") or {}
    oracle_kind = str(ores.get("oracle_kind") or spec.get("kind") or "differential").lower()

    haystack = " ".join([title, rationale, track])
    primitives: list[str] = []
    cvss = 3.0

    # Low-value / noise tracks or pure checklist findings
    if track in COMMON_HIGH_DUP_TRACKS or any(pat in haystack for pat in LOW_VALUE_IMPACT_PATTERNS):
        if not any(k in haystack for k in ("bypass", "account takeover", "ato", "cross-tenant", "rce", "sqli", "ssrf", "leak token", "credential")):
            return {
                "cvss_score": 2.3,
                "severity": "LOW",
                "impact_primitives": ["low_value_surface_noise"],
                "suppress_low_value": 2.3 < min_cvss_for_ready,
                "reason": "Temuan bersifat checklist/informasional tanpa bukti dampak eksploitasi backend atau akun.",
            }

    # High-impact primitives
    if oracle_kind == "tenant_write_readback" or any(k in haystack for k in ("mutation", "write", "tamper", "overwrite", "delete", "cross-tenant order")):
        primitives.append("cross_tenant_state_mutation")
        cvss = max(cvss, 8.1)

    if oracle_kind == "tenant_read" or track == "cross_tenant_api" or any(k in haystack for k in ("cross-tenant", "idor", "bola", "invoice", "pii")):
        primitives.append("cross_tenant_data_exposure")
        cvss = max(cvss, 7.5)

    if oracle_kind in ("token_trust_diff", "role_escalation") or track == "backend_auth_trust" or any(
        k in haystack for k in (
            "auth bypass", "privilege", "admin", "trust claim", "account takeover",
            "token exchange", "jwt", "role escalation", "mass assignment", "webview",
            "jsbridge", "intent redirection", "deeplink",
        )
    ):
        primitives.append("auth_bypass_or_privilege_escalation")
        cvss = max(cvss, 8.6)

    if int((spec.get("probe") or {}).get("concurrency") or 1) > 1 or any(
        k in haystack for k in (
            "race", "idempotency", "double", "burnpoints", "payment", "amount",
            "discount", "balance", "negative", "voucher", "checkout", "step-skip",
            "type confusion", "method override", "contentprovider",
        )
    ):
        primitives.append("business_or_financial_invariant_violation")
        cvss = max(cvss, 7.8)

    if any(k in haystack for k in (
        "sqli", "sql injection", "ssrf", "rce", "command injection", "ssti",
        "path traversal", "xxe", "deserialization", "stack trace", "sql error",
    )):
        primitives.append("server_side_injection_or_ssrf")
        cvss = max(cvss, 8.8)

    if any(k in haystack for k in ("unauthenticated", "without token", "no auth")):
        primitives.append("unauthenticated_privileged_access")
        cvss = max(cvss, 7.5)

    if any(k in haystack for k in ("secret leak", "credential leak", "api key leak", "private key", "token leak")):
        primitives.append("sensitive_credential_exposure")
        cvss = max(cvss, 7.2)

    if track == "workflow_state_integrity" and not primitives:
        primitives.append("workflow_state_integrity_bypass")
        cvss = max(cvss, 7.4)

    if track == "third_party_binding" and not primitives:
        primitives.append("third_party_trust_boundary_defect")
        cvss = max(cvss, 6.8)

    if spec.get("setup") and len(spec.get("setup") or []) >= 1:
        cvss = min(10.0, cvss + 0.3)

    if not primitives:
        # Generic differential without recognized high-impact primitive
        if ores.get("verdict") == "VERIFIED_FINDING" and ores.get("readback_confirmed"):
            primitives.append("verified_state_differential")
            cvss = max(cvss, 5.5)
        else:
            primitives.append("unclassified_low_signal")
            cvss = min(cvss, 3.5)

    if cvss >= 9.0:
        sev = "CRITICAL"
    elif cvss >= 7.0:
        sev = "HIGH"
    elif cvss >= 4.0:
        sev = "MEDIUM"
    elif cvss > 0.0:
        sev = "LOW"
    else:
        sev = "INFO"

    suppress = cvss < min_cvss_for_ready
    return {
        "cvss_score": round(cvss, 1),
        "severity": sev,
        "impact_primitives": primitives,
        "suppress_low_value": suppress,
        "reason": (
            f"Memenuhi impact primitive ({', '.join(primitives)}) dengan estimasi CVSS {cvss:.1f} ({sev})."
            if not suppress
            else f"Skor dampak terlalu rendah ({cvss:.1f} < {min_cvss_for_ready:.1f}); ditahan agar tidak menjadi spam duplikat CVSS rendah."
        ),
    }
