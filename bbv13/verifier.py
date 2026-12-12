"""Guarded multi-step verification runner for BB V13.2 Android.

Supports:
  - Multi-step `setup` chaining with `extract` (JSONPointer, `header:Name`, `regex:...`)
  - Safe template interpolation (`{{var}}`, `{{ENV:NAME}}`) across URLs, headers, bodies, and oracle rules
  - Fail-fast guard rejecting unresolved `{{...}}` placeholders before any socket I/O
  - Controlled opt-in idempotency checks (`probe.concurrency` capped strictly at 3)
  - Advisory `lessons.json` recording on `NORMAL_BEHAVIOR` (never auto-kills other microservices)
"""
from __future__ import annotations

import json
import os
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

from . import dedup, guard, oracle
from . import scope as scope_mod
from . import store as store_mod

MAX_CONCURRENCY = 3
TEMPLATE_VAR_RE = re.compile(r"\{\{\s*([A-Za-z0-9_.:-]+)\s*\}\}")


def _resolve_template_str(text: str, variables: dict[str, Any]) -> str:
    def _repl(match: re.Match[str]) -> str:
        key = match.group(1)
        if key.startswith("ENV:"):
            env_name = key.split(":", 1)[1]
            val = os.environ.get(env_name)
            if not val:
                raise ValueError(f"variabel template ENV belum diset: {{{{{key}}}}}")
            return val
        if key not in variables or variables[key] is None or variables[key] == "":
            raise ValueError(f"variabel template belum terisi: {{{{{key}}}}}")
        return str(variables[key])

    return TEMPLATE_VAR_RE.sub(_repl, text)


def render_templates(value: Any, variables: dict[str, Any]) -> Any:
    """Recursively interpolate `{{var}}` / `{{ENV:VAR}}` across strings, dicts, and lists."""
    if isinstance(value, str):
        return _resolve_template_str(value, variables)
    if isinstance(value, list):
        return [render_templates(item, variables) for item in value]
    if isinstance(value, dict):
        return {k: render_templates(v, variables) for k, v in value.items()}
    return value


def extract_variables(resp_view: dict[str, Any], extract_map: dict[str, str] | None) -> dict[str, Any]:
    """Extract variables from a response using JSONPointer, `header:<Name>`, or `regex:<pattern>`."""
    extracted: dict[str, Any] = {}
    for var_name, expr in (extract_map or {}).items():
        spec = str(expr or "").strip()
        if not spec:
            continue
        if spec.lower().startswith("header:"):
            target_h = spec.split(":", 1)[1].strip().lower()
            val = None
            for hk, hv in (resp_view.get("headers") or {}).items():
                if str(hk).lower() == target_h:
                    val = str(hv)
                    break
            if val is None:
                raise ValueError(f"gagal extract {var_name!r}: header {target_h!r} tidak ditemukan")
            extracted[var_name] = val
        elif spec.lower().startswith("regex:"):
            pat = spec.split(":", 1)[1]
            m = re.search(pat, str(resp_view.get("body_text") or ""))
            if not m:
                raise ValueError(f"gagal extract {var_name!r}: regex {pat!r} tidak cocok")
            extracted[var_name] = m.group(1) if m.groups() else m.group(0)
        else:
            found, val = oracle.json_pointer(resp_view.get("json_body"), spec)
            if not found or val is None:
                raise ValueError(f"gagal extract {var_name!r}: JSONPointer {spec!r} tidak ditemukan")
            extracted[var_name] = val
    return extracted


def _account_headers_env(policy: scope_mod.ScopePolicy, step: dict[str, Any]) -> dict[str, str]:
    merged: dict[str, str] = {}
    acct_name = str(step.get("account") or "").strip()
    if acct_name and acct_name in policy.accounts:
        merged.update(dict(policy.accounts[acct_name].get("headers_env") or {}))
    merged.update(dict(step.get("headers_env") or {}))
    return merged


def _execute_step(
    client: guard.GuardedClient,
    policy: scope_mod.ScopePolicy,
    hid: str,
    step: dict[str, Any],
    variables: dict[str, Any],
    *,
    skip_rate_limit: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Render templates, run one guarded HTTP step, and return (oracle_view, redacted_evidence)."""
    url = render_templates(str(step.get("url") or ""), variables)
    headers = render_templates(dict(step.get("headers") or {}), variables)
    json_body = render_templates(step.get("json_body"), variables) if step.get("json_body") is not None else None
    raw_body = render_templates(step.get("raw_body"), variables) if step.get("raw_body") is not None else None
    follow_redirects = step.get("follow_redirects")

    resp = client.request(
        method=str(step.get("method") or "GET"),
        url=url,
        unit_id=hid,
        headers=headers,
        headers_env=_account_headers_env(policy, step),
        json_body=json_body,
        raw_body=raw_body,
        skip_rate_limit=skip_rate_limit,
        follow_in_scope_redirects=(bool(follow_redirects) if follow_redirects is not None else None),
    )
    oracle_view = {
        "status": resp.status,
        "headers": resp.headers,
        "body_text": resp.body_text,
        "json_body": resp.json_body,
        "url": resp.url,
        "method": resp.method,
    }
    return oracle_view, resp.to_evidence_dict()


def _execute_controlled_concurrent_step(
    client: guard.GuardedClient,
    policy: scope_mod.ScopePolicy,
    hid: str,
    step: dict[str, Any],
    variables: dict[str, Any],
    concurrency: int,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run barrier-synchronized parallel requests through GuardedClient for idempotency/race checks."""
    max_cap = max(MAX_CONCURRENCY, int(getattr(policy, "max_race_concurrency", MAX_CONCURRENCY) or MAX_CONCURRENCY))
    if concurrency < 2 or concurrency > max_cap:
        raise ValueError(f"concurrency dibatasi 2..{max_cap} (non-volumetric), diminta: {concurrency}")

    barrier = threading.Barrier(concurrency, timeout=10.0)

    def _one(_idx: int) -> tuple[dict[str, Any], dict[str, Any]]:
        try:
            barrier.wait()
        except threading.BrokenBarrierError:
            pass
        return _execute_step(client, policy, hid, step, variables, skip_rate_limit=True)

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        results = list(pool.map(_one, range(concurrency)))

    views = [r[0] for r in results]
    evs = [r[1] for r in results]
    ok_2xx = sum(1 for v in views if 200 <= int(v.get("status") or 0) < 300)
    distinct_bodies = len({str(v.get("body_text") or "") for v in views})
    primary = dict(views[0])
    merged_json = dict(primary["json_body"]) if isinstance(primary.get("json_body"), dict) else {}
    merged_json["_concurrency"] = {
        "sent": concurrency,
        "ok_2xx_count": ok_2xx,
        "statuses": [int(v.get("status") or 0) for v in views],
        "distinct_bodies": distinct_bodies,
    }
    primary["json_body"] = merged_json
    return primary, {"concurrency": concurrency, "ok_2xx_count": ok_2xx, "attempts": evs}


def _record_advisory_lesson(st: store_mod.EngagementStore, hyp: dict[str, Any], eval_result: dict[str, Any]) -> None:
    """Append a non-destructive advisory observation to lessons.json (never auto-kills other services)."""
    path = st.ep.lessons_file
    lessons: list[dict[str, Any]] = []
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, list):
                lessons = loaded
        except (OSError, json.JSONDecodeError):
            lessons = []
    lessons.append({
        "ts": datetime.now(timezone.utc).isoformat(),
        "hypothesis": hyp.get("id"),
        "endpoint": hyp.get("endpoint"),
        "track": hyp.get("track"),
        "verdict": eval_result.get("verdict"),
        "summary": eval_result.get("summary"),
        "advisory_only": True,
    })
    store_mod.atomic_write_json(path, lessons[-200:])


def verify_hypothesis(
    st: store_mod.EngagementStore,
    policy: scope_mod.ScopePolicy,
    hid: str,
    *,
    spec: dict[str, Any] | None = None,
    client: guard.GuardedClient | None = None,
) -> dict[str, Any]:
    """Execute guarded single- or multi-step verification for one hypothesis and persist redacted evidence."""
    hyp = st.load_hypothesis(hid)
    if hyp is None:
        raise KeyError(f"hipotesis tidak ditemukan: {hid}")

    active_spec = spec or hyp.get("verification_spec")
    if not isinstance(active_spec, dict) or not active_spec.get("probe"):
        hyp["status"] = store_mod.STATUS_INCONCLUSIVE
        hyp["notes"].append("tidak ada verification_spec.probe yang valid")
        st.save_hypothesis(hyp)
        return {
            "id": hid,
            "status": hyp["status"],
            "verdict": store_mod.STATUS_INCONCLUSIVE,
            "blockers": oracle.blockers(hyp),
        }

    if spec is not None:
        hyp["verification_spec"] = spec

    http_client = client or guard.GuardedClient(policy, audit_log=st.ep.audit_log_file)
    hyp["attempts"] = int(hyp.get("attempts") or 0) + 1
    oracle_kind = str(active_spec.get("kind") or "differential")

    initial_variables: dict[str, Any] = dict(active_spec.get("vars") or {})
    for vname, env_name in (active_spec.get("vars_env") or {}).items():
        val = os.environ.get(str(env_name))
        if val:
            initial_variables[str(vname)] = val
    variables = dict(initial_variables)

    responses: dict[str, dict[str, Any]] = {}
    evidence_bundle: dict[str, Any] = {
        "hypothesis": hid,
        "attempt": hyp["attempts"],
        "setup_steps": [],
        "steps": {},
    }

    def _run_setup_into(target_vars: dict[str, Any], log_list: list[dict[str, Any]]) -> None:
        for idx, sstep in enumerate(active_spec.get("setup") or []):
            if not isinstance(sstep, dict):
                continue
            s_view, s_ev = _execute_step(http_client, policy, hid, sstep, target_vars)
            extracted = extract_variables(s_view, sstep.get("extract"))
            target_vars.update(extracted)
            log_list.append({
                "name": str(sstep.get("name") or f"setup_{idx + 1}"),
                "extracted_keys": sorted(extracted.keys()),
                "evidence": s_ev,
            })

    try:
        # 1. Optional multi-step setup chaining (e.g., createOrder -> extract orderId)
        _run_setup_into(variables, evidence_bundle["setup_steps"])

        # 2. Optional baseline step
        if isinstance(active_spec.get("baseline"), dict):
            bstep = active_spec["baseline"]
            view, ev = _execute_step(http_client, policy, hid, bstep, variables)
            variables.update(extract_variables(view, bstep.get("extract")))
            responses["baseline"] = view
            evidence_bundle["steps"]["baseline"] = ev

        # 3. Primary probe step (single or barrier-synchronized concurrency)
        pstep = active_spec["probe"]
        conc = int(pstep.get("concurrency") or 1)
        if conc > 1:
            probe_view, probe_ev = _execute_controlled_concurrent_step(
                http_client, policy, hid, pstep, variables, concurrency=conc
            )
        else:
            probe_view, probe_ev = _execute_step(http_client, policy, hid, pstep, variables)
        variables.update(extract_variables(probe_view, pstep.get("extract")))
        responses["probe"] = probe_view
        evidence_bundle["steps"]["probe"] = probe_ev

        # 4. Replay step (supports same_probe, fresh_setup, and auto-recovery for one-time state transitions)
        rules_raw = dict(active_spec.get("rules") or {})
        require_replay = bool(rules_raw.get("require_replay", True))
        replay_mode = str(rules_raw.get("replay_mode") or "auto").lower()
        fresh_replay_vars: dict[str, Any] | None = None

        if require_replay:
            replay_step = active_spec.get("replay") or pstep
            rep_conc = int(replay_step.get("concurrency") or 1)

            def _exec_replay(rvars: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
                if rep_conc > 1:
                    return _execute_controlled_concurrent_step(
                        http_client, policy, hid, replay_step, rvars, concurrency=rep_conc
                    )
                return _execute_step(http_client, policy, hid, replay_step, rvars)

            if replay_mode == "fresh_setup" and active_spec.get("setup"):
                fresh_replay_vars = dict(initial_variables)
                replay_setup_log: list[dict[str, Any]] = []
                _run_setup_into(fresh_replay_vars, replay_setup_log)
                evidence_bundle["replay_setup_steps"] = replay_setup_log
                rep_view, rep_ev = _exec_replay(fresh_replay_vars)
            else:
                rep_view, rep_ev = _exec_replay(variables)
                # Auto-recover one-time state-transition bugs (e.g. redeem/delete/approve returning 404/409/410 on 2nd hit)
                if (
                    replay_mode == "auto"
                    and active_spec.get("setup")
                    and 200 <= int(probe_view.get("status") or 0) < 300
                    and int(rep_view.get("status") or 0) in (400, 404, 409, 410, 422)
                ):
                    fresh_replay_vars = dict(initial_variables)
                    replay_setup_log = []
                    _run_setup_into(fresh_replay_vars, replay_setup_log)
                    evidence_bundle["replay_setup_steps"] = replay_setup_log
                    rep_view, rep_ev = _exec_replay(fresh_replay_vars)

            if fresh_replay_vars is not None:
                fresh_replay_vars.update(extract_variables(rep_view, replay_step.get("extract")))
                variables = fresh_replay_vars

            responses["replay"] = rep_view
            evidence_bundle["steps"]["replay"] = rep_ev

        # 5. Authoritative readback step
        if isinstance(active_spec.get("readback"), dict):
            rb_view, rb_ev = _execute_step(http_client, policy, hid, active_spec["readback"], variables)
            responses["readback"] = rb_view
            evidence_bundle["steps"]["readback"] = rb_ev

        # Render any `{{var}}` inside oracle assertions (e.g., expected extracted ID or canary)
        rules = render_templates(rules_raw, variables)

    except guard.ScopeBlockedError as exc:
        hyp["status"] = store_mod.STATUS_BLOCKED_SCOPE
        hyp["oracle_result"] = {
            "verdict": store_mod.STATUS_BLOCKED_SCOPE,
            "oracle_kind": oracle_kind,
            "passed": False,
            "replay_consistent": False,
            "readback_confirmed": False,
            "summary": str(exc),
            "category": exc.category,
        }
        hyp["blockers"] = [f"diblokir Scope Firewall: {exc}"]
        hyp.setdefault("notes", []).append(f"diblokir scope ({exc.category}): {exc.url}")
        st.save_hypothesis(hyp)
        st.append_audit("verify_blocked_scope", {"hid": hid, "category": exc.category, "url": exc.url})
        return {
            "id": hid,
            "status": hyp["status"],
            "verdict": store_mod.STATUS_BLOCKED_SCOPE,
            "category": exc.category,
            "reason": exc.reason,
            "blockers": hyp["blockers"],
        }
    except (guard.BudgetExceededError, ValueError, OSError) as exc:
        hyp["status"] = store_mod.STATUS_INCONCLUSIVE
        hyp["oracle_result"] = {
            "verdict": store_mod.STATUS_INCONCLUSIVE,
            "oracle_kind": oracle_kind,
            "passed": False,
            "replay_consistent": False,
            "readback_confirmed": False,
            "summary": f"verifikasi gagal dijalankan: {exc}",
        }
        hyp["blockers"] = oracle.blockers(hyp)
        hyp.setdefault("notes", []).append(f"error verifikasi: {exc}")
        st.save_hypothesis(hyp)
        return {
            "id": hid,
            "status": hyp["status"],
            "verdict": store_mod.STATUS_INCONCLUSIVE,
            "error": str(exc),
            "blockers": hyp["blockers"],
        }

    eval_result = oracle.evaluate_verification(oracle_kind, responses, rules)
    ev_entry = st.save_evidence(hid, f"verify_attempt_{hyp['attempts']}", evidence_bundle)

    hyp["oracle_result"] = eval_result
    hyp["status"] = eval_result["verdict"]
    refs = list(hyp.get("evidence_refs") or [])
    refs.append(ev_entry)
    hyp["evidence_refs"] = refs

    if eval_result["verdict"] == store_mod.STATUS_NORMAL:
        _record_advisory_lesson(st, hyp, eval_result)

    delta_data = None
    if st.ep.apk_delta_file.is_file():
        try:
            delta_data = json.loads(st.ep.apk_delta_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            delta_data = None

    hyp["duplicate_risk"] = dedup.estimate_duplicate_risk(
        hyp,
        known_issues_path=st.ep.known_issues_file,
        delta=delta_data,
    )
    min_cvss = float((active_spec.get("rules") or {}).get("min_cvss", 0.0))
    hyp["impact_assessment"] = dedup.assess_impact_and_cvss(hyp, oracle_result=eval_result, min_cvss_for_ready=min_cvss)
    if hyp["impact_assessment"].get("suppress_low_value") and hyp["status"] == store_mod.STATUS_VERIFIED:
        hyp["status"] = store_mod.STATUS_SUPPRESSED_LOW
    hyp["blockers"] = oracle.blockers(hyp)
    st.save_hypothesis(hyp)
    st.append_audit("verify_complete", {"hid": hid, "verdict": eval_result["verdict"], "sha256": ev_entry["sha256"]})

    return {
        "id": hid,
        "status": hyp["status"],
        "verdict": eval_result["verdict"],
        "oracle_result": eval_result,
        "evidence": ev_entry,
        "duplicate_risk": hyp["duplicate_risk"],
        "impact_assessment": hyp["impact_assessment"],
        "blockers": hyp["blockers"],
    }
