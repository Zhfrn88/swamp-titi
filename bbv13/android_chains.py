"""Android Source-to-Sink & Permitted-Function Multi-Chain Analyzer for BB V13.

Finds real, high-impact Android bug bounty chains WITHOUT requiring dual Auth A/B accounts:
  1. Exported Component / DeepLink -> WebView JSBridge / Token Leak / OAuth Hijack
  2. Exported Component / Intent Redirection (Untrusted Parcelable -> startActivity / FileProvider)
  3. DeepLink / Intent -> Permitted State-Changing Backend API Call (1-click CSRF / abuse)
  4. Client-Permitted Trust Gates (client-computed price/OTP/root/attestation sent to API)
  5. Exported ContentProvider / FileProvider root-path exposure & hardcoded cloud/backend secrets

Generic checklist noise (missing SSL pinning, allowBackup, standalone WebView) is excluded.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .store import STATUS_PENDING, atomic_write_json

INTENT_SOURCE_RE = re.compile(
    r"\b(?:getIntent|getData|getDataString|getQueryParameter|getStringExtra|getIntExtra|"
    r"getBooleanExtra|getParcelableExtra|getBundleExtra|getExtras)\s*\("
)
WEBVIEW_SINK_RE = re.compile(
    r"\b(?:loadUrl|loadDataWithBaseURL|evaluateJavascript|addJavascriptInterface|"
    r"setAllowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs|setAllowFileAccess)\s*\("
)
INTENT_REDIR_SINK_RE = re.compile(
    r"\b(?:startActivity|startActivityForResult|startActivities|startService|sendBroadcast|setResult)\s*\("
)
API_CALL_SINK_RE = re.compile(
    r"(?:@(?:POST|PUT|PATCH|DELETE)\s*\(|Request\.Builder\s*\(|\.newCall\s*\(|\.enqueue\s*\(|\.execute\s*\()"
)
CLIENT_TRUST_RE = re.compile(
    r"(?i)\b(?:isRooted|isEmulator|isDebug|otpVerified|isVerified|biometricVerified|"
    r"playIntegrity|safetyNet|attestation|totalAmount|finalPrice|discountAmount|"
    r"claimedRole|isAdmin|bypass|promoCode|couponCode)\b"
)
HARDCODED_SECRET_RE = re.compile(
    r"(?:AKIA[0-9A-Z]{16}|sk_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{35}|"
    r"https://[a-z0-9-]+\.firebaseio\.com|https://[a-z0-9-]+\.supabase\.co)"
)


def _resolve_component_source(jadx_dir: Path | None, component_name: str) -> Path | None:
    if jadx_dir is None or not jadx_dir.is_dir() or not component_name:
        return None
    rel_base = component_name.replace(".", "/")
    for ext in (".java", ".kt"):
        cand = jadx_dir / f"{rel_base}{ext}"
        if cand.is_file():
            return cand
    # Fallback: match basename if obfuscated or nested
    simple = component_name.rsplit(".", 1)[-1]
    if simple:
        for p in jadx_dir.rglob(f"{simple}.java"):
            return p
    return None


def _build_adb_poc(package: str, comp: dict[str, Any]) -> str:
    cname = comp.get("name") or ""
    dls = comp.get("deeplinks") or []
    if dls:
        sample_uri = dls[0]
        if "://" in sample_uri and sample_uri.endswith("://"):
            sample_uri += "open?url=https://attacker.example/poc"
        elif "?" not in sample_uri:
            sample_uri += "?url=https://attacker.example/poc"
        return f'adb shell am start -a android.intent.action.VIEW -d "{sample_uri}" {package}'
    comp_arg = f"{package}/{cname}" if package and cname else cname
    return f'adb shell am start -n "{comp_arg}" --es url "https://attacker.example/poc"'


def extract_android_chains(
    index_data: dict[str, Any],
    *,
    contracts_data: dict[str, Any] | None = None,
    out_file: Path | None = None,
) -> dict[str, Any]:
    """Correlate Manifest exported surfaces + jadx sources + HAR contracts into high-impact chains."""
    package = str(index_data.get("package") or "")
    jadx_raw = index_data.get("jadx_sources_dir")
    jadx_dir = Path(jadx_raw) if jadx_raw else None
    pkg_prefix = package.replace(".", "/").strip("/")

    chains: list[dict[str, Any]] = []
    hypotheses: list[dict[str, Any]] = []
    seen_titles: set[str] = set()

    def _add_chain(
        *,
        chain_type: str,
        title: str,
        track: str,
        severity_hint: float,
        component: str = "",
        endpoint: str = "",
        source_file: str = "",
        evidence_signals: list[str] | None = None,
        poc_hint: str = "",
        rationale: str = "",
    ) -> None:
        if title in seen_titles:
            return
        seen_titles.add(title)
        rec = {
            "chain_type": chain_type,
            "title": title,
            "track": track,
            "priority": severity_hint,
            "component": component,
            "endpoint": endpoint,
            "source_file": source_file,
            "signals": evidence_signals or [],
            "poc_hint": poc_hint,
            "rationale": rationale,
        }
        chains.append(rec)
        hypotheses.append({
            "title": title,
            "track": track,
            "endpoint": endpoint or (f"android://{package}/{component}" if component else f"android://{package}"),
            "method": "POST" if "mutation" in chain_type or "trust" in chain_type else "ANDROID_CHAIN",
            "priority": severity_hint,
            "status": STATUS_PENDING,
            "rationale": rationale + (f" | PoC: {poc_hint}" if poc_hint else ""),
        })

    # 1. Analyze exported / deep-linked Android components against jadx sources
    for comp in index_data.get("components") or []:
        if not comp.get("exported"):
            continue
        perm = str(comp.get("permission") or "").strip()
        if perm and "signature" in perm.lower():
            continue

        cname = str(comp.get("name") or "")
        ctype = str(comp.get("type") or "activity")
        dls = list(comp.get("deeplinks") or [])

        # Exported ContentProvider without permission -> high-risk data/file exposure
        if ctype == "provider" and not perm:
            auth = str(comp.get("authorities") or cname)
            _add_chain(
                chain_type="exported_content_provider",
                title=f"Unprotected Exported ContentProvider ({auth})",
                track="workflow_state_integrity",
                severity_hint=82.0,
                component=cname,
                evidence_signals=[f"exported=true", f"permission=none", f"authorities={auth}"],
                poc_hint=f"adb shell content query --uri content://{auth}/",
                rationale="ContentProvider diekspor tanpa permission sehingga aplikasi pihak ketiga berpotensi membaca/menulis data internal atau FileProvider.",
            )

        src_file = _resolve_component_source(jadx_dir, cname)
        if src_file is None:
            continue
        try:
            text = src_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        has_intent_src = bool(INTENT_SOURCE_RE.search(text))
        has_webview = bool(WEBVIEW_SINK_RE.search(text))
        has_redir = "getParcelableExtra" in text and bool(INTENT_REDIR_SINK_RE.search(text))
        has_api_call = bool(API_CALL_SINK_RE.search(text))
        rel_src = str(src_file.relative_to(jadx_dir)) if jadx_dir else str(src_file)
        poc_adb = _build_adb_poc(package, comp)

        if has_intent_src and has_webview:
            js_bridge = "addJavascriptInterface" in text
            univ_access = "setAllowUniversalAccessFromFileURLs" in text or "setAllowFileAccessFromFileURLs" in text
            _add_chain(
                chain_type="exported_deeplink_to_webview_jsbridge" if js_bridge else "exported_deeplink_to_webview",
                title=f"Exported {cname.rsplit('.', 1)[-1]} Intent/DeepLink -> WebView Sink" + (" + JSBridge" if js_bridge else ""),
                track="backend_auth_trust",
                severity_hint=90.0 if (js_bridge or univ_access) else 84.0,
                component=cname,
                source_file=rel_src,
                evidence_signals=[
                    "intent/deeplink source",
                    "WebView loadUrl/evaluateJavascript",
                    *(["addJavascriptInterface"] if js_bridge else []),
                    *(["universalFileAccess"] if univ_access else []),
                    *(["deeplinks:" + ",".join(dls[:3])] if dls else []),
                ],
                poc_hint=poc_adb,
                rationale="Input Intent/DeepLink dari aplikasi/tautan luar mengalir ke WebView sink; berisiko pencurian token/cookie, OAuth hijack, atau eksekusi JSBridge.",
            )

        if has_redir:
            _add_chain(
                chain_type="intent_redirection",
                title=f"Intent Redirection via getParcelableExtra in {cname.rsplit('.', 1)[-1]}",
                track="backend_auth_trust",
                severity_hint=86.0,
                component=cname,
                source_file=rel_src,
                evidence_signals=["exported=true", "getParcelableExtra", "startActivity/setResult"],
                poc_hint=poc_adb,
                rationale="Komponen terekspor meneruskan Parcelable Intent ke startActivity/setResult sehingga berisiko akses komponen non-exported atau FileProvider URI.",
            )

        if has_intent_src and has_api_call:
            _add_chain(
                chain_type="deeplink_to_api_mutation",
                title=f"DeepLink/Intent -> Backend API Execution in {cname.rsplit('.', 1)[-1]}",
                track="workflow_state_integrity",
                severity_hint=83.0,
                component=cname,
                source_file=rel_src,
                evidence_signals=["intent/deeplink source", "Retrofit/OkHttp API call"],
                poc_hint=poc_adb,
                rationale="Parameter DeepLink/Intent langsung memicu panggilan API backend tanpa konfirmasi eksplisit (risiko 1-click CSRF / state mutation).",
            )

    # 2. Scan app package jadx files for Client-Permitted Trust Gates & Hardcoded Secrets
    if jadx_dir is not None and jadx_dir.is_dir():
        app_files: list[Path] = []
        for jf in jadx_dir.rglob("*.java"):
            rel = jf.relative_to(jadx_dir).as_posix()
            if pkg_prefix and not rel.startswith(pkg_prefix):
                continue
            app_files.append(jf)
        # Fallback if package folder wasn't matched (obfuscated)
        if not app_files:
            app_files = [
                jf for jf in jadx_dir.rglob("*.java")
                if not jf.relative_to(jadx_dir).as_posix().startswith(("androidx/", "android/", "kotlin/", "kotlinx/", "com/google/android/"))
            ]

        for jf in app_files[:2500]:
            try:
                text = jf.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = jf.relative_to(jadx_dir).as_posix()

            trust_hits = sorted(set(CLIENT_TRUST_RE.findall(text)))
            if trust_hits and API_CALL_SINK_RE.search(text):
                _add_chain(
                    chain_type="client_permitted_trust_gate",
                    title=f"Client-Enforced Trust/Business Flag ({', '.join(trust_hits[:3])}) Paired with API Call",
                    track="workflow_state_integrity",
                    severity_hint=80.0,
                    source_file=rel,
                    evidence_signals=trust_hits[:6],
                    rationale="Aplikasi Android menghitung/memvalidasi flag kepercayaan atau harga di sisi klien sebelum memanggil API; uji manipulasi payload langsung ke endpoint.",
                )

            for sm in HARDCODED_SECRET_RE.finditer(text):
                secret_val = sm.group(0)
                kind = "firebase_or_supabase_url" if secret_val.startswith("https://") else "hardcoded_cloud_secret"
                _add_chain(
                    chain_type=kind,
                    title=f"Exposed Cloud Backend / Secret Reference in {jf.name}",
                    track="third_party_binding",
                    severity_hint=85.0 if not secret_val.startswith("https://") else 74.0,
                    endpoint=secret_val if secret_val.startswith("https://") else "",
                    source_file=rel,
                    evidence_signals=[kind],
                    rationale="Referensi backend cloud atau secret tertanam di kode klien; verifikasi aturan akses/otorisasi server (tanpa membocorkan secret).",
                )

    # 3. Correlate HAR multi-step flows (step-skipping & unverified client fields without needing Auth A/B)
    flow = (contracts_data or {}).get("chronological_flow") or []
    mutating_steps = [s for s in flow if str(s.get("method") or "").upper() in ("POST", "PUT", "PATCH", "DELETE")]
    if len(mutating_steps) >= 2:
        for idx in range(len(mutating_steps) - 1):
            s1 = mutating_steps[idx]
            s2 = mutating_steps[idx + 1]
            if s1.get("path_template") != s2.get("path_template") and (s1.get("produces_ids") or s2.get("consumes_ids")):
                _add_chain(
                    chain_type="multi_step_workflow_chain",
                    title=f"Multi-Step App Workflow Chain: {s1['path_template']} -> {s2['path_template']}",
                    track="workflow_state_integrity",
                    severity_hint=87.0,
                    endpoint=f"{s2.get('origin', '').rstrip('/')}{s2.get('path_template', '')}",
                    evidence_signals=[
                        f"step1={s1['method']} {s1['path_template']}",
                        f"step2={s2['method']} {s2['path_template']}",
                    ],
                    rationale="Alur bisnis multi-langkah teramati di traffic; kandidat kuat untuk uji step-skipping, tamper parameter klien, dan idempotency/race tanpa perlu Auth A/B.",
                )

    chains.sort(key=lambda c: (-float(c.get("priority", 0.0)), c.get("title", "")))
    result = {
        "package": package,
        "chain_count": len(chains),
        "chains": chains,
        "hypotheses": hypotheses,
    }
    if out_file is not None:
        atomic_write_json(out_file, result)
    return result
