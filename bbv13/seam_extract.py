"""Backend API & Trust-Seam Extractor with Noise Deprioritization for BB V13 Android.

Prioritizes:
  - Backend/API routes (REST, GraphQL, gRPC, Retrofit annotations if jadx sources exist)
  - Mobile identity, token exchange, and auth/header binding seams
  - Cross-tenant parameterized endpoints (/users/{id}, /orders/{id}, /tenants/{id}, ...)
  - APK version-delta newly introduced endpoints
  - Third-party integration seams (recorded as THIRD_PARTY_OBSERVED, never auto-authorized)

Deprioritizes:
  - Generic manifest checklist items
  - Standalone WebView components lacking verified backend/account impact
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import scope as scope_mod
from .store import STATUS_DEPRIORITIZED, STATUS_PENDING, atomic_write_json

RETROFIT_RE = re.compile(r'@(GET|POST|PUT|PATCH|DELETE|HEAD)\s*\(\s*"([^"]+)"\s*\)')
RETROFIT_HTTP_RE = re.compile(r'@HTTP\s*\([^)]*method\s*=\s*"([A-Z]+)"[^)]*path\s*=\s*"([^"]+)"', re.S)
HEADER_ANN_RE = re.compile(r'@Header(?:s)?\s*\(\s*"([^"]+)"\s*\)')
VENDOR_JADX_PREFIXES = (
    "androidx/",
    "android/support/",
    "kotlin/",
    "kotlinx/",
    "com/google/android/",
    "com/google/gson/",
    "com/google/protobuf/",
    "com/squareup/",
    "okhttp3/",
    "okio/",
    "retrofit2/",
    "io/reactivex/",
    "org/apache/",
)

TENANT_PARAM_RE = re.compile(
    r"(?i)(?:user|account|tenant|org|organization|member|profile|order|invoice|ticket|wallet|document|file|record|project)s?/(?:\{[^}]+\}|:[a-z0-9_]+|[0-9]+|[a-f0-9-]{8,})"
)
AUTH_SEAM_RE = re.compile(
    r"(?i)(?:/oauth|/auth|/token|/session|/login|/exchange|/verify|/attest|/link|/bind|/sso|/federat|/firebase|/cognito|/webhook|/callback)"
)
STATE_MUTATION_RE = re.compile(
    r"(?i)(?:/transfer|/checkout|/approve|/invite|/role|/admin|/settings|/email|/phone|/payout|/withdraw|/refund|/status|/update|/delete)"
)


def _scan_jadx_routes(jadx_dir: Path | None, package_name: str = "") -> list[dict[str, Any]]:
    """Extract Retrofit HTTP annotations and custom auth headers from jadx Java sources, prioritizing app package."""
    if jadx_dir is None or not jadx_dir.is_dir():
        return []
    pkg_prefix = package_name.replace(".", "/").strip("/")
    app_files: list[Path] = []
    other_files: list[Path] = []
    for java_file in jadx_dir.rglob("*.java"):
        rel = java_file.relative_to(jadx_dir).as_posix()
        if rel.startswith(VENDOR_JADX_PREFIXES):
            continue
        if pkg_prefix and rel.startswith(pkg_prefix):
            app_files.append(java_file)
        else:
            other_files.append(java_file)

    ordered = app_files + other_files
    found: list[dict[str, Any]] = []
    for java_file in ordered[:5000]:
        try:
            text = java_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if (
            "@GET" not in text
            and "@POST" not in text
            and "@PUT" not in text
            and "@PATCH" not in text
            and "@DELETE" not in text
            and "@HTTP" not in text
        ):
            continue
        headers = HEADER_ANN_RE.findall(text)
        rel_path = str(java_file.relative_to(jadx_dir))
        for verb, path in RETROFIT_RE.findall(text):
            found.append({
                "method": verb.upper(),
                "path": path.strip(),
                "source_file": rel_path,
                "headers": headers[:8],
            })
        for verb, path in RETROFIT_HTTP_RE.findall(text):
            found.append({
                "method": verb.upper(),
                "path": path.strip(),
                "source_file": rel_path,
                "headers": headers[:8],
            })
    return found


def _classify_track(endpoint: str, is_third_party: bool) -> tuple[str, float, list[str]]:
    """Assign BB V13 priority track and base score from endpoint semantics."""
    reasons: list[str] = []
    score = 45.0
    track = "cross_tenant_api"

    if AUTH_SEAM_RE.search(endpoint):
        track = "third_party_binding" if is_third_party else "backend_auth_trust"
        score += 30.0
        reasons.append("endpoint terkait autentikasi/token/trust-binding")
    if TENANT_PARAM_RE.search(endpoint):
        if track == "cross_tenant_api":
            score += 25.0
        else:
            score += 12.0
        reasons.append("pola parameter objek/tenant terdeteksi")
    if STATE_MUTATION_RE.search(endpoint):
        if track == "cross_tenant_api":
            track = "workflow_state_integrity"
        score += 20.0
        reasons.append("indikasi operasi perubahan state sensitif")
    if "/graphql" in endpoint.lower():
        score += 15.0
        reasons.append("endpoint GraphQL")
    if not reasons:
        reasons.append("endpoint backend teramati di APK")
    return track, score, reasons


def extract_seams(
    index_data: dict[str, Any],
    out_dir: Path,
    *,
    scope_policy: scope_mod.ScopePolicy | None = None,
    delta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build api_map.json, seams.json, prioritized hypotheses, and deprioritized noise list."""
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    delta_urls = set((delta or {}).get("added_urls") or [])
    delta_paths = set((delta or {}).get("added_api_paths") or [])
    delta_sdks = set((delta or {}).get("added_sdks") or [])

    jadx_dir = Path(index_data["jadx_sources_dir"]) if index_data.get("jadx_sources_dir") else None
    retrofit_routes = _scan_jadx_routes(jadx_dir, package_name=str(index_data.get("package") or ""))

    in_scope_hosts: set[str] = set()
    third_party_hosts: set[str] = set()
    seams: list[dict[str, Any]] = []
    prioritized: list[dict[str, Any]] = []
    deprioritized: list[dict[str, Any]] = []

    seen_endpoints: set[str] = set()

    # 1. Full URLs from APK
    for url in index_data.get("urls") or []:
        parsed = urlparse(url)
        if not parsed.hostname:
            continue
        try:
            origin = scope_mod.normalize_origin(url)
        except ValueError:
            continue

        if scope_policy is not None:
            cat, _ = scope_policy.classify_url(url)
            is_in_scope = cat == scope_mod.IN_SCOPE_TARGET
        else:
            is_in_scope = False

        if is_in_scope:
            in_scope_hosts.add(origin)
        else:
            third_party_hosts.add(origin)

        path = parsed.path or "/"
        norm_key = f"{origin}{path}"
        if norm_key in seen_endpoints:
            continue
        seen_endpoints.add(norm_key)

        track, score, reasons = _classify_track(norm_key, is_third_party=not is_in_scope)
        is_delta = url in delta_urls or path in delta_paths
        if is_delta:
            score += 20.0
            reasons.append("baru muncul pada APK version-delta")

        seam = {
            "endpoint": url,
            "origin": origin,
            "path": path,
            "method": "GET",
            "scope_status": scope_mod.IN_SCOPE_TARGET if is_in_scope else scope_mod.THIRD_PARTY_OBSERVED,
            "track": track,
            "score": round(score, 1),
            "is_delta_new": is_delta,
            "reasons": reasons,
        }
        seams.append(seam)

        if is_in_scope or is_delta or AUTH_SEAM_RE.search(norm_key):
            prioritized.append({
                "title": f"[{track}] {parsed.path or '/'} ({parsed.hostname})",
                "track": track,
                "endpoint": url,
                "method": "GET",
                "priority": round(score if is_in_scope else max(score - 15.0, 20.0), 1),
                "status": STATUS_PENDING,
                "is_delta_new": is_delta,
                "scope_status": seam["scope_status"],
                "rationale": "; ".join(reasons) + (
                    "" if is_in_scope else " (host pihak ketiga: uji sisi backend target atau tunggu otorisasi scope)"
                ),
            })

    # 2. Relative API paths & Retrofit routes (paired with primary in-scope origin if available)
    primary_origin = (scope_policy.in_scope_origins[0] if scope_policy and scope_policy.in_scope_origins else "")
    rel_candidates: list[tuple[str, str, str]] = [
        (r["method"], r["path"], f"Retrofit ({r['source_file']})") for r in retrofit_routes
    ]
    for p in index_data.get("api_paths") or []:
        rel_candidates.append(("GET", p, "DEX/resource string"))

    for method, rel_path, source_kind in rel_candidates:
        clean_path = rel_path if rel_path.startswith("/") else "/" + rel_path
        full_ep = f"{primary_origin}{clean_path}" if primary_origin else clean_path
        if full_ep in seen_endpoints:
            continue
        seen_endpoints.add(full_ep)

        track, score, reasons = _classify_track(clean_path, is_third_party=False)
        is_delta = clean_path in delta_paths
        if is_delta:
            score += 20.0
            reasons.append("path baru pada APK version-delta")
        reasons.append(f"sumber: {source_kind}")

        seam = {
            "endpoint": full_ep,
            "origin": primary_origin,
            "path": clean_path,
            "method": method,
            "scope_status": scope_mod.IN_SCOPE_TARGET if primary_origin else "UNBOUND_RELATIVE",
            "track": track,
            "score": round(score, 1),
            "is_delta_new": is_delta,
            "reasons": reasons,
        }
        seams.append(seam)
        prioritized.append({
            "title": f"[{track}] {method} {clean_path}",
            "track": track,
            "endpoint": full_ep,
            "method": method,
            "priority": round(score, 1),
            "status": STATUS_PENDING,
            "is_delta_new": is_delta,
            "scope_status": seam["scope_status"],
            "rationale": "; ".join(reasons),
        })

    # 3. Third-party SDK binding observations (never auto-in-scope!)
    sdk_bindings = []
    for sdk in index_data.get("third_party_sdks") or []:
        if sdk in ("retrofit_okhttp",):
            continue
        sdk_bindings.append({
            "sdk": sdk,
            "is_delta_new": sdk in delta_sdks,
            "note": "Periksa batas kepercayaan backend aplikasi target terhadap token/identitas SDK ini; layanan pihak ketiga tetap out-of-scope default.",
        })

    # 4. Noise deprioritization: standalone WebView & generic manifest checklist items
    for wv in index_data.get("webview_hints") or []:
        deprioritized.append({
            "title": f"[webview_low_impact] {wv}",
            "track": "webview_low_impact",
            "status": STATUS_DEPRIORITIZED,
            "priority": 5.0,
            "rationale": "WebView standalone tanpa jalur dampak backend/akun terverifikasi diturunkan prioritasnya sesuai kebijakan V13.",
        })
    if index_data.get("uses_cleartext"):
        deprioritized.append({
            "title": "[generic_manifest_checklist] android:usesCleartextTraffic=true",
            "track": "generic_manifest_checklist",
            "status": STATUS_DEPRIORITIZED,
            "priority": 3.0,
            "rationale": "Temuan checklist manifest generik tanpa bukti dampak backend nyata diturunkan prioritasnya.",
        })
    if not index_data.get("network_security_config"):
        deprioritized.append({
            "title": "[ssl_pinning_absent_only] Tanpa networkSecurityConfig kustom",
            "track": "ssl_pinning_absent_only",
            "status": STATUS_DEPRIORITIZED,
            "priority": 2.0,
            "rationale": "Absennya pinning/networkSecurityConfig saja bukan prioritas riset backend V13.",
        })

    prioritized.sort(key=lambda item: (-float(item.get("priority", 0.0)), item.get("endpoint", "")))
    seams.sort(key=lambda item: (-float(item.get("score", 0.0)), item.get("endpoint", "")))

    api_map = {
        "package": index_data.get("package", ""),
        "in_scope_hosts": sorted(in_scope_hosts),
        "third_party_hosts": sorted(third_party_hosts),
        "retrofit_routes": retrofit_routes,
        "sdk_bindings": sdk_bindings,
        "auth_hints": index_data.get("auth_hints") or [],
    }
    output = {
        "package": index_data.get("package", ""),
        "in_scope_hosts": sorted(in_scope_hosts),
        "third_party_hosts": sorted(third_party_hosts),
        "sdk_bindings": sdk_bindings,
        "seams": seams,
        "prioritized_hypotheses": prioritized,
        "deprioritized": deprioritized,
    }
    atomic_write_json(out_dir / "api_map.json", api_map)
    atomic_write_json(out_dir / "seams.json", output)
    return output
