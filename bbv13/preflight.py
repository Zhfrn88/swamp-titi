"""Fast 10-second preflight egress & auth readiness check for BB V13.2 Android.

Runs 1 lightweight GET per `in_scope_origins` via GuardedClient (respecting
ScopePolicy + denied_origins + private-IP rules) and checks whether configured
account ENV vars exist — preventing wasted hours on geo-blocked targets.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import guard
from . import scope as scope_mod
from .store import atomic_write_json

STATUS_READY = "READY_FOR_LIVE"
STATUS_EDGE_BLOCKED = "EDGE_GEOBLOCKED_NEEDS_VPN"
STATUS_AUTH_MISSING = "REACHABLE_BUT_AUTH_ENV_MISSING"
STATUS_UNREACHABLE = "ORIGIN_UNREACHABLE"


def _detect_edge_block(status: int, headers: dict[str, str], body: str) -> tuple[bool, str]:
    """Identify edge WAF / geo-block denials (Akamai, Cloudflare, CloudFront) vs app responses."""
    lower_headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    server = lower_headers.get("server", "").lower()
    body_l = (body or "").lower()

    if status == 403:
        if "akamaighost" in server or "akamai" in server or ("access denied" in body_l and "reference #" in body_l):
            return True, "Akamai edge 403 geo-block / access denied"
        if "cloudflare" in server and ("cf-mitigated" in lower_headers or "attention required" in body_l or "just a moment" in body_l):
            return True, "Cloudflare edge challenge / 403 block"
        if "cloudfront" in server and "the amazon cloudfront distribution is configured to block access from your country" in body_l:
            return True, "CloudFront geo-restriction 403"
    return False, ""


def run_preflight(
    policy: scope_mod.ScopePolicy,
    *,
    output_path: Path | None = None,
    audit_log: Path | None = None,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Check origin reachability and ENV account presence without leaking any secret values."""
    client = guard.GuardedClient(policy, audit_log=audit_log, timeout=timeout)
    origins_report: list[dict[str, Any]] = []

    reachable_count = 0
    edge_blocked_count = 0
    error_count = 0

    for origin in policy.in_scope_origins:
        url = origin.rstrip("/") + "/"
        try:
            resp = client.request("GET", url, unit_id="preflight")
            is_edge, edge_reason = _detect_edge_block(resp.status, resp.headers, resp.body_text)
            if is_edge:
                edge_blocked_count += 1
                state = "EDGE_BLOCKED"
            else:
                reachable_count += 1
                state = "REACHABLE"
            origins_report.append({
                "origin": origin,
                "state": state,
                "status": resp.status,
                "server": next((v for k, v in resp.headers.items() if k.lower() == "server"), ""),
                "elapsed_ms": resp.elapsed_ms,
                "detail": edge_reason or f"HTTP {resp.status} dari aplikasi/origin",
            })
        except guard.ScopeBlockedError as exc:
            error_count += 1
            origins_report.append({
                "origin": origin,
                "state": "SCOPE_BLOCKED",
                "status": 0,
                "detail": str(exc),
            })
        except OSError as exc:
            error_count += 1
            origins_report.append({
                "origin": origin,
                "state": "NETWORK_ERROR",
                "status": 0,
                "detail": str(exc),
            })

    # Check presence of configured account ENV vars (NEVER record values!)
    accounts_ready: dict[str, dict[str, Any]] = {}
    for acct_name, acct_cfg in (policy.accounts or {}).items():
        env_map = dict(acct_cfg.get("headers_env") or {})
        missing = [env_var for env_var in env_map.values() if not os.environ.get(str(env_var))]
        accounts_ready[acct_name] = {
            "ready": bool(env_map) and not missing,
            "missing_env": missing,
        }

    any_account_ready = any(a["ready"] for a in accounts_ready.values())

    if not policy.in_scope_origins:
        verdict = STATUS_UNREACHABLE
        advice = "Belum ada in_scope_origins di scope.json."
    elif edge_blocked_count == len(policy.in_scope_origins):
        verdict = STATUS_EDGE_BLOCKED
        advice = "Semua origin terkena edge geo-block/WAF. Jangan bakar waktu live verify; sambungkan VPN resmi program dulu."
    elif reachable_count == 0:
        verdict = STATUS_UNREACHABLE
        advice = "Tidak ada origin in-scope yang dapat dijangkau dari host ini."
    elif accounts_ready and not any_account_ready:
        verdict = STATUS_AUTH_MISSING
        advice = "Origin dapat dijangkau! Set minimal BB_AUTH_A di environment variable untuk verifikasi terautentikasi (atau uji 0-vs-1 unauth dulu)."
    else:
        verdict = STATUS_READY
        advice = "Origin reachable dan minimal 1 akun uji ENV siap; lanjutkan verifikasi penuh."

    report = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "project": policy.project,
        "verdict": verdict,
        "advice": advice,
        "origins": origins_report,
        "accounts": accounts_ready,
        "summary": {
            "total_origins": len(policy.in_scope_origins),
            "reachable": reachable_count,
            "edge_blocked": edge_blocked_count,
            "errors": error_count,
        },
    }
    if output_path is not None:
        atomic_write_json(output_path, report)
    return report
