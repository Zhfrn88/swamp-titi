"""Reactive Two-Phase Explore Engine (Explore -> Prove) for BB V13 Android.

Unlike static verification specs, the Explore phase gives the AI (or deterministic mutator)
freedom to probe endpoints, inspect live redacted responses, mutate payloads, chain
multi-step flows from `contracts.json`, run barrier-synchronized race bursts, and hunt
high-impact business-logic / zero-day anomalies while enforcing:
  1. Hard ScopePolicy + GuardedClient transport safety (no 3P leaks, no private-IP SSRF, zero raw secrets).
  2. Anti-low-CVSS & anti-duplicate gating (`dedup.assess_impact_and_cvss` rejects CVSS < 4.0).
  3. Promotion into reproducible `verification_spec` hypotheses for the deterministic Prove phase.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import android_chains
from . import config as cfg_mod
from . import dedup, guard, llm, oracle
from . import scope as scope_mod
from . import store as store_mod
from . import verifier

STACK_TRACE_RE = re.compile(
    r"(?i)(traceback \(most recent|sqlstate|syntaxerror|sqlite3\.|psycopg2|sequelize|prisma|"
    r"nullpointerexception|java\.lang\.[a-z]+exception|stacktrace|fatal error)"
)
RACE_MARKER_RE = re.compile(r"(?i)(burn|redeem|voucher|coupon|promo|transfer|withdraw|payout|claim|checkout|vote)")
AMOUNT_KEY_RE = re.compile(r"(?i)(amount|price|total|discount|qty|quantity|points|balance|fee|credit)")
PRIV_KEY_RE = re.compile(r"(?i)(role|admin|is_admin|elevated|scope|tier|verified|permission)")


def _load_json_safe(path: Path) -> Any:
    if not path.is_file():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _compact_body_for_llm(body: Any, max_chars: int = 32000) -> Any:
    """Keep generous redacted response context for 1M-context LLMs while bounding extreme binary blobs."""
    if body is None:
        return None
    if isinstance(body, dict):
        compact: dict[str, Any] = {}
        for idx, (k, v) in enumerate(body.items()):
            if idx >= 200:
                compact["_truncated_keys"] = len(body) - 200
                break
            compact[k] = _compact_body_for_llm(v, max_chars=4000)
        return compact
    if isinstance(body, list):
        items = [_compact_body_for_llm(x, max_chars=2000) for x in body[:50]]
        if len(body) > 50:
            items.append(f"...(+{len(body) - 50} items)")
        return items
    text = str(body)
    if len(text) > max_chars:
        return text[:max_chars] + "...[truncated]"
    return body


def _digest_response(resp: guard.HttpResponse, baseline: guard.HttpResponse | None = None) -> dict[str, Any]:
    """Create a compact redacted response digest with anomaly signals for reactive reasoning."""
    signals: list[str] = []
    if resp.status >= 500:
        signals.append("server_5xx")
    if STACK_TRACE_RE.search(resp.body_text or ""):
        signals.append("stack_trace_or_sql_error")
    if baseline is not None:
        if resp.status != baseline.status:
            signals.append(f"status_changed_{baseline.status}_to_{resp.status}")
        if isinstance(resp.json_body, dict) and isinstance(baseline.json_body, dict):
            new_keys = sorted(set(resp.json_body.keys()) - set(baseline.json_body.keys()))
            if new_keys:
                signals.append(f"new_json_keys:{','.join(new_keys[:5])}")
            if resp.json_body != baseline.json_body and 200 <= resp.status < 300:
                signals.append("json_body_differs_from_baseline")

    json_keys: list[str] = []
    if isinstance(resp.json_body, dict):
        json_keys = sorted(str(k) for k in resp.json_body.keys())[:25]

    return {
        "method": resp.method,
        "url": resp.redacted_request.get("url", resp.url),
        "status": resp.status,
        "elapsed_ms": resp.elapsed_ms,
        "body_len": len(resp.body_text or ""),
        "json_keys": json_keys,
        "signals": signals,
        "redacted_body": _compact_body_for_llm(resp.redacted_response.get("body"), max_chars=32000),
    }


def gather_explore_targets(st: store_mod.EngagementStore, policy: scope_mod.ScopePolicy) -> list[dict[str, Any]]:
    """Build ranked exploration surfaces from contracts.json, seams.json, and un-spec'd hypotheses."""
    targets: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    contracts_data = _load_json_safe(st.ep.contracts_file) or {}
    seams_data = (
        _load_json_safe(st.ep.apk_current_dir / "seams.json")
        or _load_json_safe(st.ep.apk_dir / "seams.json")
        or {}
    )
    delta_data = _load_json_safe(st.ep.apk_delta_file) or {}
    delta_paths = set(delta_data.get("added_api_paths") or [])
    delta_urls = set(delta_data.get("added_urls") or [])

    # 1. Grounded HAR contracts (richest signal: exact headers, ID pointers, request schema)
    for c in contracts_data.get("contracts") or []:
        origin = str(c.get("origin") or "")
        path_tpl = str(c.get("path_template") or "/")
        sample_path = str(c.get("sample_path") or path_tpl)
        method = str(c.get("method") or "GET").upper()
        # Use observed concrete sample_path so parameterized endpoints (/orders/123) don't send literal {id}
        url = f"{origin.rstrip('/')}{sample_path}"
        cat, _ = policy.classify_url(url)
        if cat != scope_mod.IN_SCOPE_TARGET:
            continue
        key = (method, f"{origin.rstrip('/')}{path_tpl}")
        if key in seen:
            continue
        seen.add(key)
        score = 70.0
        if c.get("request_id_pointers") or c.get("response_id_pointers"):
            score += 15.0
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            score += 12.0
        if RACE_MARKER_RE.search(path_tpl):
            score += 8.0
        if path_tpl in delta_paths or url in delta_urls:
            score += 15.0
        targets.append({
            "source": "har_contract",
            "method": method,
            "url": url,
            "path": path_tpl,
            "sample_path": sample_path,
            "score": score,
            "contract": c,
            "chronological_flow": contracts_data.get("chronological_flow") or [],
            "is_delta_new": path_tpl in delta_paths or url in delta_urls,
        })

    # 2. Pending hypotheses that do not yet have a verification_spec
    for h in st.list_hypotheses():
        if h.get("status") != store_mod.STATUS_PENDING or isinstance(h.get("verification_spec"), dict):
            continue
        url = str(h.get("endpoint") or "")
        method = str(h.get("method") or "GET").upper()
        if not url.startswith(("http://", "https://")):
            continue
        cat, _ = policy.classify_url(url)
        if cat != scope_mod.IN_SCOPE_TARGET:
            continue
        key = (method, url)
        if key in seen:
            continue
        seen.add(key)
        targets.append({
            "source": "pending_hypothesis",
            "hypothesis_id": h.get("id"),
            "method": method,
            "url": url,
            "path": urlparse(url).path or "/",
            "track": h.get("track") or "cross_tenant_api",
            "score": float(h.get("priority", 50.0)),
            "is_delta_new": bool(h.get("is_delta_new")),
        })

    # 3. In-scope APK seams
    for s in seams_data.get("seams") or []:
        if s.get("scope_status") != scope_mod.IN_SCOPE_TARGET:
            continue
        url = str(s.get("endpoint") or "")
        method = str(s.get("method") or "GET").upper()
        if not url.startswith(("http://", "https://")):
            continue
        key = (method, url)
        if key in seen:
            continue
        seen.add(key)
        targets.append({
            "source": "apk_seam",
            "method": method,
            "url": url,
            "path": str(s.get("path") or "/"),
            "track": s.get("track") or "cross_tenant_api",
            "score": float(s.get("score", 45.0)),
            "is_delta_new": bool(s.get("is_delta_new")),
        })

    targets.sort(key=lambda t: (-float(t.get("score", 0.0)), t["url"], t["method"]))
    return targets


def _active_accounts(policy: scope_mod.ScopePolicy) -> list[str]:
    """Return ONLY account names whose required ENV vars are actually populated (never fails if 0)."""
    active: list[str] = []
    for name, cfg in (policy.accounts or {}).items():
        env_map = dict((cfg or {}).get("headers_env") or {})
        if env_map and all(bool(os.environ.get(str(v))) for v in env_map.values()):
            active.append(name)
    return active


def _acct_headers(policy: scope_mod.ScopePolicy, account: str) -> dict[str, str]:
    if account and account in policy.accounts:
        return dict(policy.accounts[account].get("headers_env") or {})
    return {}


def _promote_candidate_if_impactful(
    st: store_mod.EngagementStore,
    candidate: dict[str, Any],
    trace: list[dict[str, Any]],
    min_cvss: float = 4.0,
) -> tuple[dict[str, Any] | None, dict[str, Any]]:
    """Gate candidate promotion strictly by Impact/CVSS (anti-low-CVSS & anti-duplicate)."""
    impact = dedup.assess_impact_and_cvss(candidate, min_cvss_for_ready=min_cvss)
    if impact.get("suppress_low_value"):
        return None, impact

    spec = candidate.get("verification_spec")
    if not isinstance(spec, dict) or not isinstance(spec.get("probe"), dict):
        return None, {
            **impact,
            "suppress_low_value": True,
            "reason": "Kandidat tidak menyertakan verification_spec.probe yang dapat direproduksi.",
        }

    # Avoid duplicate queued endpoints with same title/endpoint
    existing = st.list_hypotheses()
    for h in existing:
        if h.get("endpoint") == candidate.get("endpoint") and h.get("title") == candidate.get("title"):
            if not isinstance(h.get("verification_spec"), dict):
                h["verification_spec"] = spec
                h["impact_assessment"] = impact
                h["exploration_trace"] = trace[-12:]
                h["priority"] = max(float(h.get("priority", 50.0)), float(candidate.get("priority", 85.0)))
                st.save_hypothesis(h)
                return h, impact
            return h, impact

    # If a pending un-spec'd hypothesis exists for the exact endpoint, upgrade it in place
    for h in existing:
        if (
            h.get("status") == store_mod.STATUS_PENDING
            and not isinstance(h.get("verification_spec"), dict)
            and h.get("endpoint") == candidate.get("endpoint")
        ):
            h["title"] = str(candidate.get("title") or h.get("title"))
            h["track"] = str(candidate.get("track") or h.get("track"))
            h["method"] = str(candidate.get("method") or h.get("method") or "GET").upper()
            h["priority"] = max(float(h.get("priority", 50.0)), float(candidate.get("priority", 85.0)))
            h["rationale"] = str(candidate.get("rationale") or h.get("rationale") or "")
            h["verification_spec"] = spec
            h["impact_assessment"] = impact
            h["exploration_trace"] = trace[-12:]
            st.save_hypothesis(h)
            return h, impact

    saved = st.add_hypothesis({
        **candidate,
        "impact_assessment": impact,
        "exploration_trace": trace[-12:],
        "status": store_mod.STATUS_PENDING,
    })
    return saved, impact


def _build_contract_sample_body(contract: dict[str, Any], override: dict[str, Any] | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {}
    for ptr in contract.get("request_json_pointers") or []:
        key = ptr.lstrip("/").split("/", 1)[0]
        if not key or key.isdigit():
            continue
        if AMOUNT_KEY_RE.search(key):
            body[key] = 100
        elif "role" in key.lower():
            body[key] = "standard"
        else:
            body.setdefault(key, "test-value")
    if override:
        body.update(override)
    return body


def _heuristic_explore_surface(
    st: store_mod.EngagementStore,
    policy: scope_mod.ScopePolicy,
    client: guard.GuardedClient,
    target: dict[str, Any],
    *,
    min_cvss: float = 4.0,
) -> dict[str, Any]:
    """Creative deterministic mutator: weird patterns, step-skip, mass assignment, race, and client-trust abuse (no Auth A/B required)."""
    url = target["url"]
    method = target["method"]
    path = target["path"]
    contract = target.get("contract") or {}
    active_accts = _active_accounts(policy)
    acct_primary = active_accts[0] if active_accts else ""
    acct_secondary = active_accts[1] if len(active_accts) > 1 else ""
    unit_id = f"explore:{target.get('hypothesis_id') or f'{method}:{path}'}"

    trace: list[dict[str, Any]] = []
    promoted: list[dict[str, Any]] = []
    suppressed: list[dict[str, Any]] = []
    req_headers = dict(contract.get("non_sensitive_headers") or {})

    # 1. Probe baseline with optional single session or unauthenticated directly (never fails if no ENV auth!)
    sample_body = _build_contract_sample_body(contract) if method in ("POST", "PUT", "PATCH") else None
    try:
        base_resp = client.request(
            method,
            url,
            unit_id=unit_id,
            headers=req_headers,
            headers_env=_acct_headers(policy, acct_primary),
            json_body=sample_body,
        )
    except (guard.ScopeBlockedError, guard.BudgetExceededError, ValueError, OSError) as exc:
        return {"url": url, "method": method, "trace": trace, "promoted": [], "suppressed": [], "error": str(exc)}

    trace.append({"action": "baseline", "account": acct_primary or "unauth", **_digest_response(base_resp)})

    # 2. Unauthenticated exposure & optional dual-account differential (only if user configured active accounts)
    if method == "GET" and acct_primary:
        if base_resp.status == 200 and isinstance(base_resp.json_body, dict) and not base_resp.json_body.get("is_public"):
            sensitive_keys = [
                k for k in ("owner", "email", "phone", "canary", "user_id", "account_id")
                if k in base_resp.json_body
            ]
            if sensitive_keys:
                # 2a) Unauthenticated access check (works with 1 session vs 0 auth, no Auth B needed)
                try:
                    unauth_resp = client.request("GET", url, unit_id=unit_id, headers=req_headers)
                    trace.append({"action": "unauth_diff", **_digest_response(unauth_resp, base_resp)})
                    if unauth_resp.status == 200 and unauth_resp.json_body == base_resp.json_body:
                        cand = {
                            "title": f"Unauthenticated exposure of sensitive record at {path}",
                            "track": "cross_tenant_api",
                            "endpoint": url,
                            "method": "GET",
                            "priority": 90.0,
                            "is_delta_new": bool(target.get("is_delta_new")),
                            "rationale": "Endpoint mengembalikan record bertanda kepemilikan/PII tanpa token Authorization.",
                            "verification_spec": {
                                "kind": "tenant_read",
                                "baseline": {"method": "GET", "url": url, "account": acct_primary, "headers": req_headers},
                                "probe": {"method": "GET", "url": url, "headers": req_headers},
                                "rules": {
                                    "probe_assertions": [
                                        {"kind": "status_in", "values": [200]},
                                        {"kind": "json_pointer_exists", "pointer": "/" + sensitive_keys[0]},
                                    ],
                                    "require_replay": True,
                                },
                            },
                        }
                        saved, imp = _promote_candidate_if_impactful(st, cand, trace, min_cvss=min_cvss)
                        (promoted if saved else suppressed).append(saved or imp)
                except (guard.ScopeBlockedError, guard.BudgetExceededError, ValueError, OSError):
                    pass

                # 2b) Optional secondary-account differential ONLY when 2 active accounts are populated
                if acct_secondary:
                    try:
                        b_resp = client.request(
                            "GET",
                            url,
                            unit_id=unit_id,
                            headers=req_headers,
                            headers_env=_acct_headers(policy, acct_secondary),
                        )
                        trace.append({"action": "cross_tenant_b_diff", **_digest_response(b_resp, base_resp)})
                        owner_val = str(
                            base_resp.json_body.get("owner")
                            or base_resp.json_body.get("user_id")
                            or base_resp.json_body.get("email")
                            or ""
                        )
                        owner_ptr = (
                            "/owner" if "owner" in base_resp.json_body
                            else ("/user_id" if "user_id" in base_resp.json_body else "/email")
                        )
                        if (
                            b_resp.status == 200
                            and b_resp.json_body == base_resp.json_body
                            and owner_val
                            and owner_val.lower() not in ("public", "anonymous", "system")
                        ):
                            cand = {
                                "title": f"Cross-tenant exposure of {owner_val} record at {path}",
                                "track": "cross_tenant_api",
                                "endpoint": url,
                                "method": "GET",
                                "priority": 93.0,
                                "is_delta_new": bool(target.get("is_delta_new")),
                                "rationale": f"{acct_primary} dan {acct_secondary} keduanya menerima record privat identik milik {owner_val} pada {path}.",
                                "verification_spec": {
                                    "kind": "tenant_read",
                                    "baseline": {"method": "GET", "url": url, "account": acct_secondary, "headers": req_headers},
                                    "probe": {"method": "GET", "url": url, "account": acct_primary, "headers": req_headers},
                                    "rules": {
                                        "probe_assertions": [
                                            {"kind": "status_in", "values": [200]},
                                            {"kind": "json_pointer_equals", "pointer": owner_ptr, "expected": owner_val},
                                        ],
                                        "require_replay": True,
                                    },
                                },
                            }
                            saved, imp = _promote_candidate_if_impactful(st, cand, trace, min_cvss=min_cvss)
                            (promoted if saved else suppressed).append(saved or imp)
                    except (guard.ScopeBlockedError, guard.BudgetExceededError, ValueError, OSError):
                        pass

    # 3. Mobile/API trust-header & privilege-claim tampering on auth/exchange endpoints (works single/unauth!)
    if any(tok in path.lower() for tok in ("/auth", "/oauth", "/token", "/exchange", "/login", "/sso")):
        trust_payload = dict(sample_body or {})
        trust_payload["claimed_role"] = "org_admin"
        try:
            elev_resp = client.request(
                "POST" if method == "GET" else method,
                url,
                unit_id=unit_id,
                headers={**req_headers, "X-Mobile-Trust-Claim": "provider-verified-admin"},
                headers_env=_acct_headers(policy, acct_primary),
                json_body=trust_payload,
            )
            dig = _digest_response(elev_resp, base_resp)
            trace.append({"action": "trust_claim_tamper", **dig})
            if (
                elev_resp.status == 200
                and isinstance(elev_resp.json_body, dict)
                and (elev_resp.json_body.get("elevated") is True or "admin" in str(elev_resp.json_body.get("scope", "")).lower())
            ):
                cand = {
                    "title": f"Auth trust-claim privilege escalation at {path}",
                    "track": "backend_auth_trust",
                    "endpoint": url,
                    "method": "POST" if method == "GET" else method,
                    "priority": 94.0,
                    "is_delta_new": bool(target.get("is_delta_new")),
                    "rationale": "Server menerima header klaim trust sisi klien untuk menaikkan hak akses/scope.",
                    "verification_spec": {
                        "kind": "token_trust_diff",
                        "baseline": {
                            "method": "POST" if method == "GET" else method,
                            "url": url,
                            "account": acct_primary,
                            "headers": req_headers,
                            "json_body": sample_body or {"claimed_role": "standard"},
                        },
                        "probe": {
                            "method": "POST" if method == "GET" else method,
                            "url": url,
                            "account": acct_primary,
                            "headers": {**req_headers, "X-Mobile-Trust-Claim": "provider-verified-admin"},
                            "json_body": trust_payload,
                        },
                        "rules": {
                            "baseline_assertions": [{"kind": "status_in", "values": [200]}],
                            "probe_assertions": [
                                {"kind": "status_in", "values": [200]},
                                {"kind": "json_pointer_differs_from_baseline", "pointer": "/elevated"}
                                if "elevated" in elev_resp.json_body
                                else {"kind": "body_contains_any", "needles": ["admin", "elevated"]},
                            ],
                            "require_replay": True,
                        },
                    },
                }
                saved, imp = _promote_candidate_if_impactful(st, cand, trace, min_cvss=min_cvss)
                (promoted if saved else suppressed).append(saved or imp)
        except (guard.ScopeBlockedError, guard.BudgetExceededError, ValueError, OSError):
            pass

    # 4. Controlled barrier-synchronized race burst on idempotency-sensitive endpoints (single/unauth!)
    if method == "POST" and RACE_MARKER_RE.search(path):
        burst_n = max(2, min(int(getattr(policy, "max_race_concurrency", 3) or 3), 5))
        try:
            statuses: list[int] = []
            for _ in range(2):
                r = client.request(
                    "POST",
                    url,
                    unit_id=unit_id,
                    headers=req_headers,
                    headers_env=_acct_headers(policy, acct_primary),
                    json_body=sample_body or {"discount": 100},
                    skip_rate_limit=True,
                )
                statuses.append(r.status)
            trace.append({"action": "idempotency_probe", "statuses": statuses, "burst": burst_n})
            if all(200 <= s < 300 for s in statuses):
                cand = {
                    "title": f"Missing idempotency / race-condition duplicate action at {path}",
                    "track": "workflow_state_integrity",
                    "endpoint": url,
                    "method": "POST",
                    "priority": 88.0,
                    "is_delta_new": bool(target.get("is_delta_new")),
                    "rationale": "Request POST sensitif dieksekusi berulang paralel tanpa idempotency key / lock.",
                    "verification_spec": {
                        "kind": "differential",
                        "probe": {
                            "method": "POST",
                            "url": url,
                            "account": acct_primary,
                            "headers": req_headers,
                            "json_body": sample_body or {"discount": 100},
                            "concurrency": min(burst_n, int(getattr(policy, "max_race_concurrency", 3) or 3)),
                        },
                        "rules": {
                            "probe_assertions": [
                                {"kind": "status_in", "values": [200, 201]},
                                {"kind": "concurrency_ok_count_gte", "value": 2},
                            ],
                            "require_replay": False,
                        },
                    },
                }
                saved, imp = _promote_candidate_if_impactful(st, cand, trace, min_cvss=min_cvss)
                (promoted if saved else suppressed).append(saved or imp)
        except (guard.ScopeBlockedError, guard.BudgetExceededError, ValueError, OSError):
            pass

    # 5. Weird Patterns on permitted mutations: negative amounts, mass assignment, type confusion / 5xx leaks
    if method in ("POST", "PUT", "PATCH") and isinstance(sample_body, dict):
        # 5a) Negative numeric invariant tampering
        amt_keys = [k for k in sample_body if AMOUNT_KEY_RE.search(k)]
        if amt_keys:
            tampered = dict(sample_body)
            for ak in amt_keys:
                tampered[ak] = -1
            try:
                t_resp = client.request(
                    method,
                    url,
                    unit_id=unit_id,
                    headers=req_headers,
                    headers_env=_acct_headers(policy, acct_primary),
                    json_body=tampered,
                )
                trace.append({"action": "negative_amount_tamper", **_digest_response(t_resp, base_resp)})
                if 200 <= t_resp.status < 300 and isinstance(t_resp.json_body, dict):
                    body_dump = json.dumps(t_resp.json_body)
                    if "-1" in body_dump:
                        cand = {
                            "title": f"Business-logic negative amount acceptance at {path}",
                            "track": "workflow_state_integrity",
                            "endpoint": url,
                            "method": method,
                            "priority": 92.0,
                            "is_delta_new": bool(target.get("is_delta_new")),
                            "rationale": f"Endpoint menerima nilai negatif ({amt_keys[0]}=-1) dan mengembalikan 2xx.",
                            "verification_spec": {
                                "kind": "differential",
                                "probe": {
                                    "method": method,
                                    "url": url,
                                    "account": acct_primary,
                                    "headers": req_headers,
                                    "json_body": tampered,
                                },
                                "rules": {
                                    "probe_assertions": [
                                        {"kind": "status_in", "values": [200, 201]},
                                        {"kind": "body_contains", "needle": "-1"},
                                    ],
                                    "require_replay": True,
                                },
                            },
                        }
                        saved, imp = _promote_candidate_if_impactful(st, cand, trace, min_cvss=min_cvss)
                        (promoted if saved else suppressed).append(saved or imp)
            except (guard.ScopeBlockedError, guard.BudgetExceededError, ValueError, OSError):
                pass

        # 5b) Mass-assignment privilege injection on permitted endpoint
        if not any(tok in path.lower() for tok in ("/auth", "/oauth", "/token", "/exchange", "/login", "/sso")):
            mass_payload = {
                **sample_body,
                "role": "admin",
                "is_admin": True,
                "verified": True,
                "elevated": True,
            }
            try:
                m_resp = client.request(
                    method,
                    url,
                    unit_id=unit_id,
                    headers=req_headers,
                    headers_env=_acct_headers(policy, acct_primary),
                    json_body=mass_payload,
                )
                trace.append({"action": "mass_assignment_probe", **_digest_response(m_resp, base_resp)})
                if 200 <= m_resp.status < 300 and isinstance(m_resp.json_body, dict):
                    base_dump = json.dumps(base_resp.json_body or {})
                    if (
                        (m_resp.json_body.get("is_admin") is True and "is_admin" not in base_dump)
                        or (m_resp.json_body.get("role") == "admin" and '"role": "admin"' not in base_dump)
                        or (m_resp.json_body.get("elevated") is True and '"elevated": true' not in base_dump.lower())
                    ):
                        cand = {
                            "title": f"Mass assignment privilege attribute reflection at {path}",
                            "track": "backend_auth_trust",
                            "endpoint": url,
                            "method": method,
                            "priority": 91.0,
                            "is_delta_new": bool(target.get("is_delta_new")),
                            "rationale": "Payload mass-assignment (role/is_admin/elevated) diterima dan dipersist/direfleksikan server.",
                            "verification_spec": {
                                "kind": "token_trust_diff",
                                "baseline": {
                                    "method": method,
                                    "url": url,
                                    "account": acct_primary,
                                    "headers": req_headers,
                                    "json_body": sample_body,
                                },
                                "probe": {
                                    "method": method,
                                    "url": url,
                                    "account": acct_primary,
                                    "headers": req_headers,
                                    "json_body": mass_payload,
                                },
                                "rules": {
                                    "probe_assertions": [
                                        {"kind": "status_in", "values": [200, 201]},
                                        {"kind": "body_contains_any", "needles": ['"admin"', '"is_admin": true', '"elevated": true']},
                                    ],
                                    "require_replay": True,
                                },
                            },
                        }
                        saved, imp = _promote_candidate_if_impactful(st, cand, trace, min_cvss=min_cvss)
                        (promoted if saved else suppressed).append(saved or imp)
            except (guard.ScopeBlockedError, guard.BudgetExceededError, ValueError, OSError):
                pass

        # 5c) JSON Type Confusion / Weird shape probe (detects SQLi/stacktrace/unexpected bypass)
        str_keys = [k for k, v in sample_body.items() if isinstance(v, str)]
        if str_keys:
            confused_body = dict(sample_body)
            confused_body[str_keys[0]] = {"$ne": ""}
            try:
                c_resp = client.request(
                    method,
                    url,
                    unit_id=unit_id,
                    headers=req_headers,
                    headers_env=_acct_headers(policy, acct_primary),
                    json_body=confused_body,
                )
                c_dig = _digest_response(c_resp, base_resp)
                trace.append({"action": "type_confusion_probe", **c_dig})
                if "stack_trace_or_sql_error" in c_dig["signals"]:
                    cand = {
                        "title": f"Type confusion triggers SQL/Stack-Trace leak at {path}",
                        "track": "workflow_state_integrity",
                        "endpoint": url,
                        "method": method,
                        "priority": 89.0,
                        "is_delta_new": bool(target.get("is_delta_new")),
                        "rationale": f"Input JSON type-confused ({str_keys[0]}={{'$ne': ''}}) memicu stack trace / SQL error.",
                        "verification_spec": {
                            "kind": "differential",
                            "probe": {
                                "method": method,
                                "url": url,
                                "account": acct_primary,
                                "headers": req_headers,
                                "json_body": confused_body,
                            },
                            "rules": {
                                "probe_assertions": [
                                    {"kind": "body_regex", "pattern": STACK_TRACE_RE.pattern},
                                ],
                                "require_replay": True,
                            },
                        },
                    }
                    saved, imp = _promote_candidate_if_impactful(st, cand, trace, min_cvss=min_cvss)
                    (promoted if saved else suppressed).append(saved or imp)
            except (guard.ScopeBlockedError, guard.BudgetExceededError, ValueError, OSError):
                pass

    # 6. Multi-step workflow chains (Step-Skipping + Producer->Consumer Amount Tamper, zero Auth A/B needed!)
    flow = target.get("chronological_flow") or []
    if flow and method == "POST" and contract.get("request_id_pointers"):
        req_id_key = contract["request_id_pointers"][0].lstrip("/").split("/")[0]
        producers = [
            step for step in flow
            if step.get("method") == "POST"
            and step.get("path_template") != path
            and any(req_id_key.lower() in pid.lower() for pid in (step.get("produces_ids") or []))
        ]
        if producers:
            # 6a) Step-Skipping check: try calling step 2 directly with synthetic/skipped state ID
            skip_body = dict(sample_body or {})
            skip_body[req_id_key] = "skip-step-000"
            try:
                skip_resp = client.request(
                    method,
                    url,
                    unit_id=unit_id,
                    headers=req_headers,
                    headers_env=_acct_headers(policy, acct_primary),
                    json_body=skip_body,
                )
                trace.append({"action": "step_skip_probe", **_digest_response(skip_resp, base_resp)})
                if 200 <= skip_resp.status < 300:
                    cand = {
                        "title": f"Workflow step-skipping bypass at {path} without {producers[0]['path_template']}",
                        "track": "workflow_state_integrity",
                        "endpoint": url,
                        "method": method,
                        "priority": 91.0,
                        "is_delta_new": bool(target.get("is_delta_new")),
                        "rationale": f"Endpoint {path} menerima eksekusi langsung dengan ID non-eksisten tanpa melewati {producers[0]['path_template']}.",
                        "verification_spec": {
                            "kind": "differential",
                            "probe": {
                                "method": method,
                                "url": url,
                                "account": acct_primary,
                                "headers": req_headers,
                                "json_body": skip_body,
                            },
                            "rules": {
                                "probe_assertions": [{"kind": "status_in", "values": [200, 201]}],
                                "require_replay": True,
                            },
                        },
                    }
                    saved, imp = _promote_candidate_if_impactful(st, cand, trace, min_cvss=min_cvss)
                    (promoted if saved else suppressed).append(saved or imp)
            except (guard.ScopeBlockedError, guard.BudgetExceededError, ValueError, OSError):
                pass

        if producers and any(AMOUNT_KEY_RE.search(p) for p in (contract.get("request_json_pointers") or [])):
            prod = producers[0]
            prod_url = f"{prod['origin'].rstrip('/')}{prod['path_template']}"
            amt_ptr = next(p for p in contract["request_json_pointers"] if AMOUNT_KEY_RE.search(p))
            amt_key = amt_ptr.lstrip("/").split("/")[0]
            prod_id_ptr = next(pid for pid in prod["produces_ids"] if req_id_key.lower() in pid.lower())

            readback_step = next(
                (
                    step for step in flow
                    if step.get("method") == "GET"
                    and ("{" in str(step.get("path_template") or "") or step.get("path_template", "").startswith(prod["path_template"].rsplit("/", 1)[0]))
                ),
                None,
            )
            readback_spec: dict[str, Any] | None = None
            readback_rules: list[dict[str, Any]] = []
            if readback_step is not None:
                rb_tpl = str(readback_step["path_template"])
                rb_path = re.sub(r"\{(?:id|uuid)\}", f"{{{{{req_id_key}}}}}", rb_tpl)
                readback_spec = {
                    "method": "GET",
                    "url": f"{readback_step['origin'].rstrip('/')}{rb_path}",
                    "account": acct_primary,
                    "headers": req_headers,
                }

            try:
                s_resp = client.request(prod["method"], prod_url, unit_id=unit_id, headers=req_headers, headers_env=_acct_headers(policy, acct_primary))
                found_id, extracted_id = oracle.json_pointer(s_resp.json_body, prod_id_ptr)
                if found_id and extracted_id:
                    p_resp = client.request(
                        method,
                        url,
                        unit_id=unit_id,
                        headers=req_headers,
                        headers_env=_acct_headers(policy, acct_primary),
                        json_body={req_id_key: extracted_id, amt_key: 1},
                    )
                    trace.append({"action": "multi_step_amount_tamper", "setup_id": extracted_id, **_digest_response(p_resp)})
                    if 200 <= p_resp.status < 300:
                        if readback_spec is not None:
                            rb_url = verifier.render_templates(readback_spec["url"], {req_id_key: extracted_id})
                            rb_resp = client.request("GET", rb_url, unit_id=unit_id, headers=req_headers, headers_env=_acct_headers(policy, acct_primary))
                            if 200 <= rb_resp.status < 300 and isinstance(rb_resp.json_body, dict):
                                obs_ptr = None
                                for cand_key in ("paid_amount", amt_key, "amount", "total", "price"):
                                    if cand_key in rb_resp.json_body and isinstance(rb_resp.json_body[cand_key], (int, float)):
                                        obs_ptr = f"/{cand_key}"
                                        break
                                if obs_ptr:
                                    readback_rules = [
                                        {"kind": "status_in", "values": [200]},
                                        {"kind": "json_pointer_equals", "pointer": obs_ptr, "expected": rb_resp.json_body[obs_ptr.lstrip("/")]},
                                    ]
                                    if "expected_amount" in rb_resp.json_body and isinstance(rb_resp.json_body["expected_amount"], (int, float)):
                                        readback_rules.append({
                                            "kind": "invariant_compare",
                                            "left": f"readback:{obs_ptr}",
                                            "op": "<",
                                            "right": "readback:/expected_amount",
                                        })
                                else:
                                    readback_spec = None
                                    readback_rules = []
                            else:
                                readback_spec = None
                                readback_rules = []

                        cand = {
                            "title": f"Multi-step {prod['path_template']} -> {path} client amount tamper",
                            "track": "workflow_state_integrity",
                            "endpoint": url,
                            "method": method,
                            "priority": 95.0,
                            "is_delta_new": bool(target.get("is_delta_new")),
                            "rationale": f"Flow {prod['path_template']} menghasilkan {prod_id_ptr} yang dikonsumsi oleh {path} bersama field {amt_key}.",
                            "verification_spec": {
                                "kind": "tenant_write_readback" if readback_spec else "differential",
                                "setup": [{
                                    "name": "producer_step",
                                    "method": prod["method"],
                                    "url": prod_url,
                                    "account": acct_primary,
                                    "headers": req_headers,
                                    "extract": {req_id_key: prod_id_ptr},
                                }],
                                "probe": {
                                    "method": method,
                                    "url": url,
                                    "account": acct_primary,
                                    "headers": req_headers,
                                    "json_body": {req_id_key: f"{{{{{req_id_key}}}}}", amt_key: 1},
                                },
                                **({"readback": readback_spec} if readback_spec else {}),
                                "rules": {
                                    "probe_assertions": [{"kind": "status_in", "values": [200, 201]}],
                                    **({"readback_assertions": readback_rules} if readback_rules else {}),
                                    "replay_mode": "fresh_setup",
                                    "require_replay": True,
                                },
                            },
                        }
                        saved, imp = _promote_candidate_if_impactful(st, cand, trace, min_cvss=min_cvss)
                        (promoted if saved else suppressed).append(saved or imp)
            except (guard.ScopeBlockedError, guard.BudgetExceededError, ValueError, OSError):
                pass

    return {
        "url": url,
        "method": method,
        "trace": trace,
        "promoted": [p["id"] for p in promoted if isinstance(p, dict) and p.get("id")],
        "suppressed": suppressed,
    }


def _llm_explore_surface(
    st: store_mod.EngagementStore,
    policy: scope_mod.ScopePolicy,
    client: guard.GuardedClient,
    omp_client: llm.OMPClient,
    model: str,
    target: dict[str, Any],
    *,
    max_turns: int = 5,
    min_cvss: float = 4.0,
    prior_trace: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Interactive reactive LLM exploration loop: Observe -> Reason -> Probe -> Mutate -> Promote PoC."""
    url = target["url"]
    method = target["method"]
    tpath = target["path"]
    unit_id = f"explore-llm:{target.get('hypothesis_id') or f'{method}:{tpath}'}"
    accounts = _active_accounts(policy)
    session_vars: dict[str, Any] = {}
    trace: list[dict[str, Any]] = []
    promoted_ids: list[str] = []
    suppressed: list[dict[str, Any]] = []
    seen_probes: set[str] = set()
    feedback_note = ""
    gateway_aborted = False

    system_prompt = (
        "You are an autonomous ethical Android AppSec & Bug Bounty researcher in the BB V13 EXPLORE phase.\n"
        "CRITICAL RULES:\n"
        "- Do NOT ask for or depend on dual Auth A/B accounts. If `available_accounts` is empty, explore unauthenticated, "
        "guest/signup flows, Android client-permitted functions, weird input patterns, and multi-step chains directly!\n"
        "- Focus on functions permitted for the Android client that cause NEGATIVE IMPACT when abused: "
        "step-skipping, negative/zero amounts, mass assignment (role/is_admin/verified/status), JSON type confusion (`[]`, `{\"$ne\": \"\"}`), "
        "HTTP method override (`X-HTTP-Method-Override`), single-session race conditions, client trust headers, and DeepLink/WebView chains.\n"
        "- Do NOT waste time on missing security headers, SSL pinning, or low-CVSS (< 4.0) noise.\n"
        "On each turn, return ONLY ONE valid JSON object with an `action` field:\n"
        '1) {"action":"send_probe","method":"GET|POST|PATCH|PUT|DELETE","url":"...","account":"","headers":{},"json_body":null,"raw_body":null,"concurrency":1,"follow_redirects":false,"extract":{},"reason":"..."}\n'
        '2) {"action":"promote_poc","title":"...","track":"cross_tenant_api|backend_auth_trust|workflow_state_integrity|third_party_binding","priority":90,"rationale":"...","verification_spec":{...}}\n'
        '3) {"action":"stop","reason":"..."}'
    )

    for turn in range(1, max(1, max_turns) + 1):
        context = {
            "turn": turn,
            "max_turns": max_turns,
            "target": {
                "method": method,
                "url": url,
                "path": target.get("path"),
                "contract": target.get("contract"),
                "is_delta_new": target.get("is_delta_new"),
            },
            "available_accounts": accounts,
            "max_race_concurrency": getattr(policy, "max_race_concurrency", 3),
            "session_vars": session_vars,
            "already_probed_by_mutator": (prior_trace or [])[-10:],
            "trace_history": trace[-10:],
            "feedback": feedback_note,
        }
        run = omp_client.ask_json(
            "explorer",
            model,
            system_prompt,
            json.dumps(context, ensure_ascii=False),
            use_cache=False,
        )
        if not run.items:
            if run.fatal_gateway_error:
                gateway_aborted = True
                trace.append({"turn": turn, "action": "gateway_abort", "error": run.error})
            break
        cmd = run.items[0]
        action = str(cmd.get("action") or "stop").lower()
        feedback_note = ""

        if action == "stop":
            trace.append({"turn": turn, "action": "stop", "reason": str(cmd.get("reason") or "")})
            break

        if action == "promote_poc":
            cand = {
                "title": str(cmd.get("title") or f"Explored finding at {target.get('path')}"),
                "track": str(cmd.get("track") or "workflow_state_integrity"),
                "endpoint": url,
                "method": method,
                "priority": float(cmd.get("priority", 90.0)),
                "rationale": str(cmd.get("rationale") or ""),
                "is_delta_new": bool(target.get("is_delta_new")),
                "verification_spec": cmd.get("verification_spec"),
            }
            saved, imp = _promote_candidate_if_impactful(st, cand, trace, min_cvss=min_cvss)
            if saved is not None:
                promoted_ids.append(saved["id"])
                trace.append({"turn": turn, "action": "promote_poc", "status": "PROMOTED", "hid": saved["id"], "cvss": imp["cvss_score"]})
                break
            suppressed.append(imp)
            feedback_note = f"Promotion rejected ({imp.get('reason')}). Pivot to higher-impact exploitation or stop."
            trace.append({"turn": turn, "action": "promote_poc", "status": "SUPPRESSED", "reason": imp.get("reason")})
            continue

        if action == "send_probe":
            try:
                raw_hdrs = cmd.get("headers") or {}
                if not isinstance(raw_hdrs, dict):
                    raise ValueError("`headers` harus berupa JSON object")
                probe_url = verifier.render_templates(str(cmd.get("url") or url), session_vars)
                probe_method = str(cmd.get("method") or method).upper()
                probe_acct = str(cmd.get("account") or "")
                probe_hdrs = verifier.render_templates(dict(raw_hdrs), session_vars)
                probe_json = verifier.render_templates(cmd.get("json_body"), session_vars) if cmd.get("json_body") is not None else None
                probe_raw = verifier.render_templates(cmd.get("raw_body"), session_vars) if cmd.get("raw_body") is not None else None
                conc = int(cmd.get("concurrency") or 1)
                follow_redir = bool(cmd.get("follow_redirects", False))

                probe_sig = json.dumps([probe_method, probe_url, probe_acct, probe_json, probe_raw, conc], sort_keys=True)
                if probe_sig in seen_probes:
                    feedback_note = "Duplicate probe skipped; mutate payload/method or stop."
                    trace.append({"turn": turn, "action": "duplicate_probe_skipped"})
                    continue
                seen_probes.add(probe_sig)

                if conc > 1:
                    step_spec = {
                        "method": probe_method,
                        "url": probe_url,
                        "account": probe_acct,
                        "headers": probe_hdrs,
                        "json_body": probe_json,
                        "raw_body": probe_raw,
                        "follow_redirects": follow_redir,
                    }
                    view, _ = verifier._execute_controlled_concurrent_step(
                        client, policy, unit_id, step_spec, session_vars, concurrency=conc
                    )
                    trace.append({
                        "turn": turn,
                        "action": "send_probe_burst",
                        "method": probe_method,
                        "url": probe_url,
                        "status": view.get("status"),
                        "concurrency": (view.get("json_body") or {}).get("_concurrency"),
                    })
                else:
                    resp = client.request(
                        probe_method,
                        probe_url,
                        unit_id=unit_id,
                        headers=probe_hdrs,
                        headers_env=_acct_headers(policy, probe_acct),
                        json_body=probe_json,
                        raw_body=probe_raw,
                        follow_in_scope_redirects=follow_redir,
                    )
                    if isinstance(cmd.get("extract"), dict) and cmd["extract"]:
                        try:
                            extracted = verifier.extract_variables(
                                {
                                    "status": resp.status,
                                    "headers": resp.headers,
                                    "body_text": resp.body_text,
                                    "json_body": resp.json_body,
                                },
                                cmd["extract"],
                            )
                            session_vars.update(extracted)
                        except ValueError:
                            pass
                    trace.append({
                        "turn": turn,
                        "action": "send_probe",
                        "account": probe_acct or "unauth",
                        **_digest_response(resp),
                    })
            except (guard.ScopeBlockedError, guard.BudgetExceededError, ValueError, TypeError, KeyError, OSError) as exc:
                feedback_note = f"Probe blocked/failed: {exc}"
                trace.append({"turn": turn, "action": "send_probe_error", "error": str(exc)})
                if isinstance(exc, guard.BudgetExceededError):
                    break

    return {
        "url": url,
        "method": method,
        "trace": trace,
        "promoted": promoted_ids,
        "suppressed": suppressed,
        "gateway_aborted": gateway_aborted,
    }


def _should_invoke_llm_on_surface(target: dict[str, Any], h_res: dict[str, Any]) -> bool:
    """Skip expensive LLM turns on unreachable/dead 404/edge-blocked surfaces."""
    if h_res.get("promoted") or h_res.get("error"):
        return False
    h_trace = h_res.get("trace") or []
    if not h_trace:
        return False
    base = h_trace[0]
    base_status = int(base.get("status") or 0)
    has_signals = any(bool(item.get("signals")) for item in h_trace)
    # Don't burn LLM tokens on dead 404s or 502/503 unless anomaly signals appeared
    if base_status in (0, 404, 502, 503) and not has_signals:
        return False
    return True


def run_explore_loop(
    st: store_mod.EngagementStore,
    policy: scope_mod.ScopePolicy,
    cfg: cfg_mod.V13Config | None = None,
    *,
    max_surfaces: int = 15,
    max_turns: int = 5,
    use_llm: bool = False,
    min_cvss: float = 4.0,
    max_llm_calls: int | None = None,
) -> dict[str, Any]:
    """Run Phase-1 Reactive Explore across ranked surfaces, promoting high-impact PoCs for Phase-2 Prove."""
    state = st.load_state()
    state["phase"] = "EXPLORING"
    st.save_state(state)

    # Also auto-discover Android source-to-sink chains (DeepLink/WebView/Intent Redirection/Client Trust)
    chains_summary: dict[str, Any] | None = None
    idx_data = _load_json_safe(st.ep.apk_current_dir / "index.json")
    if isinstance(idx_data, dict):
        contracts_data = _load_json_safe(st.ep.contracts_file) or {}
        chains_out = st.ep.apk_current_dir / "android_chains.json"
        chains_summary = android_chains.extract_android_chains(
            idx_data,
            contracts_data=contracts_data,
            out_file=chains_out,
        )

    targets = gather_explore_targets(st, policy)[:max(1, max_surfaces)]
    client = guard.GuardedClient(policy, audit_log=st.ep.audit_log_file)

    omp_client: llm.OMPClient | None = None
    explorer_model = ""
    if use_llm:
        omp_client = llm.OMPClient(st.ep.cache_dir, retries=3, max_calls=max_llm_calls)
        active_cfg = cfg or cfg_mod.load_config() or cfg_mod.V13Config()
        explorer_model = active_cfg.roles.get("analyst") or active_cfg.roles.get("orchestrator") or ""

    results: list[dict[str, Any]] = []
    all_promoted: list[str] = []
    all_suppressed: list[dict[str, Any]] = []
    llm_circuit_open = False

    for tgt in targets:
        # Run fast heuristic/mutator exploration first (0 LLM tokens!)
        h_res = _heuristic_explore_surface(st, policy, client, tgt, min_cvss=min_cvss)
        all_promoted.extend(h_res.get("promoted") or [])
        all_suppressed.extend(h_res.get("suppressed") or [])
        surface_summary = dict(h_res)

        # Invoke LLM ONLY on live/promising surfaces, with token-capped digest & circuit-breaker
        if (
            use_llm
            and not llm_circuit_open
            and omp_client is not None
            and explorer_model
            and _should_invoke_llm_on_surface(tgt, h_res)
        ):
            l_res = _llm_explore_surface(
                st,
                policy,
                client,
                omp_client,
                explorer_model,
                tgt,
                max_turns=max_turns,
                min_cvss=min_cvss,
                prior_trace=h_res.get("trace") or [],
            )
            all_promoted.extend(l_res.get("promoted") or [])
            all_suppressed.extend(l_res.get("suppressed") or [])
            surface_summary["llm_trace"] = l_res.get("trace") or []
            if l_res.get("gateway_aborted") or omp_client.consecutive_gateway_errors >= 2:
                llm_circuit_open = True

        results.append(surface_summary)

    st.append_audit(
        "explore_complete",
        {
            "surfaces": len(targets),
            "promoted": all_promoted,
            "suppressed_count": len(all_suppressed),
        },
    )
    return {
        "project": st.ep.slug,
        "active_accounts": _active_accounts(policy),
        "android_chains_found": (chains_summary or {}).get("chain_count", 0),
        "surfaces_explored": len(targets),
        "promoted_hypotheses": list(dict.fromkeys(all_promoted)),
        "suppressed_low_impact": len(all_suppressed),
        "llm_calls_made": omp_client.calls_made if omp_client is not None else 0,
        "llm_circuit_open": llm_circuit_open,
        "details": results,
    }
