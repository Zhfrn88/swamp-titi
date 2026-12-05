"""Deterministic semantic oracle and READY report gate for BB V13 Android.

Strictly distinguishes:
  - VERIFIED_FINDING : authorization/trust boundary violation proven by semantic comparison
                       (JSONPointer, canary/owner diff, authoritative state readback) + clean replay
  - NORMAL_BEHAVIOR  : server enforced boundary (401/403/404, identical safe response, unchanged state)
  - HYPOTHESIS       : partial signal or flaky replay — never allowed into READY reports
  - INCONCLUSIVE     : missing required response or execution error

`blockers()` guarantees no hypothesis can be promoted to READY without passing every
mandatory verification invariant.
"""
from __future__ import annotations

import re
from typing import Any

from .store import (
    STATUS_HYPOTHESIS,
    STATUS_INCONCLUSIVE,
    STATUS_NORMAL,
    STATUS_VERIFIED,
)


def json_pointer(doc: Any, pointer: str) -> tuple[bool, Any]:
    """Resolve an RFC 6901 JSONPointer (e.g. '/data/owner_id') against a parsed JSON document."""
    if doc is None:
        return False, None
    ptr = str(pointer or "").strip()
    if ptr in ("", "/"):
        return True, doc
    if not ptr.startswith("/"):
        ptr = "/" + ptr
    cur = doc
    for raw_part in ptr.lstrip("/").split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list):
            try:
                idx = int(part)
                cur = cur[idx]
            except (ValueError, IndexError):
                return False, None
        else:
            return False, None
    return True, cur


def _header_get(headers: dict[str, str] | None, name: str) -> str | None:
    target = name.lower()
    for k, v in (headers or {}).items():
        if str(k).lower() == target:
            return str(v)
    return None


def _match_assertion(resp: dict[str, Any], rule: dict[str, Any]) -> tuple[bool, str]:
    """Evaluate one semantic assertion against a normalized response dict."""
    kind = str(rule.get("kind") or "status").lower()
    status = int(resp.get("status") or 0)
    body_json = resp.get("json_body")
    body_text = str(resp.get("body_text") or "")
    headers = resp.get("headers") or {}

    if kind == "status_in":
        allowed = [int(x) for x in (rule.get("values") or [])]
        ok = status in allowed
        return ok, f"status={status} in {allowed}"

    if kind == "status_not_in":
        disallowed = [int(x) for x in (rule.get("values") or [])]
        ok = status not in disallowed
        return ok, f"status={status} not in {disallowed}"

    if kind == "json_pointer_equals":
        found, val = json_pointer(body_json, str(rule.get("pointer") or ""))
        expected = rule.get("expected")
        ok = found and val == expected
        return ok, f"pointer {rule.get('pointer')}={val!r} == {expected!r}"

    if kind == "json_pointer_not_equals":
        found, val = json_pointer(body_json, str(rule.get("pointer") or ""))
        forbidden = rule.get("forbidden")
        ok = found and val != forbidden
        return ok, f"pointer {rule.get('pointer')}={val!r} != {forbidden!r}"

    if kind == "json_pointer_contains":
        found, val = json_pointer(body_json, str(rule.get("pointer") or ""))
        needle = str(rule.get("needle") or "")
        ok = found and needle in str(val)
        return ok, f"pointer {rule.get('pointer')} contains {needle!r}"

    if kind == "json_pointer_exists":
        found, val = json_pointer(body_json, str(rule.get("pointer") or ""))
        ok = found and val is not None and val != ""
        return ok, f"pointer {rule.get('pointer')} exists (found={found})"

    if kind == "body_contains":
        needle = str(rule.get("needle") or "")
        ok = needle in body_text
        return ok, f"body contains {needle!r}"

    if kind == "body_regex":
        pat = str(rule.get("pattern") or "")
        ok = bool(re.search(pat, body_text))
        return ok, f"body regex /{pat}/"

    if kind == "header_equals":
        hname = str(rule.get("header") or "")
        hval = _header_get(headers, hname)
        expected = str(rule.get("expected") or "")
        ok = hval is not None and hval.lower() == expected.lower()
        return ok, f"header {hname}={hval!r} == {expected!r}"

    return False, f"jenis assertion tidak dikenal: {kind!r}"


def evaluate_verification(
    kind: str,
    responses: dict[str, dict[str, Any]],
    rules: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate collected responses against a verification oracle specification.

    Supported kinds:
      - tenant_read           : Account A reads Account B's protected resource; compare owner/canary.
      - tenant_write_readback : Account A mutates Account B's resource; Account B authoritative readback confirms state change.
      - token_trust_diff      : Compare baseline identity/scope vs elevated/forged-binding trust claim.
      - role_escalation       : Low-privilege account invokes privileged endpoint + authoritative check.
      - differential          : Generic A/B semantic response differential.
    """
    oracle_kind = str(kind or "differential").lower()
    checks: list[dict[str, Any]] = []

    def _run_group(resp_key: str, rule_list: list[dict[str, Any]]) -> bool:
        resp = responses.get(resp_key)
        if not resp:
            checks.append({"step": resp_key, "ok": False, "detail": "response tidak tersedia"})
            return False
        all_ok = True
        for rule in rule_list:
            ok, detail = _match_assertion(resp, rule)
            checks.append({"step": resp_key, "ok": ok, "detail": detail})
            if not ok:
                all_ok = False
        return all_ok

    primary = responses.get("probe") or responses.get("attempt_1")
    replay = responses.get("replay") or responses.get("attempt_2")

    if not primary:
        return {
            "verdict": STATUS_INCONCLUSIVE,
            "oracle_kind": oracle_kind,
            "passed": False,
            "replay_consistent": False,
            "readback_confirmed": False,
            "checks": [{"step": "probe", "ok": False, "detail": "tidak ada response utama"}],
            "summary": "Tidak ada response utama untuk dievaluasi.",
        }

    # Evaluate baseline expectations (e.g., victim owns resource before mutation)
    baseline_ok = True
    if rules.get("baseline_assertions"):
        baseline_ok = _run_group("baseline", list(rules["baseline_assertions"]))

    # Evaluate primary boundary-violation assertions
    probe_rules = list(rules.get("probe_assertions") or [])
    if not probe_rules:
        return {
            "verdict": STATUS_INCONCLUSIVE,
            "oracle_kind": oracle_kind,
            "passed": False,
            "replay_consistent": False,
            "readback_confirmed": False,
            "checks": checks,
            "summary": "Spec tidak memiliki probe_assertions.",
        }
    probe_ok = _run_group("probe", probe_rules)

    # Normal-behavior explicit rules (e.g., 401/403/404 or safe-data response)
    normal_rules = list(rules.get("normal_assertions") or [])
    normal_matched = False
    if normal_rules:
        normal_matched = _run_group("probe", normal_rules)

    # Replay consistency check (must reproduce cleanly)
    replay_required = bool(rules.get("require_replay", True))
    replay_ok = True
    if replay_required:
        if not replay:
            replay_ok = False
            checks.append({"step": "replay", "ok": False, "detail": "replay belum dijalankan"})
        else:
            replay_ok = _run_group("replay", probe_rules)

    # Authoritative readback check for state-changing tests
    readback_required = oracle_kind == "tenant_write_readback" or bool(rules.get("readback_assertions"))
    readback_ok = True
    if readback_required:
        rb_rules = list(rules.get("readback_assertions") or [])
        if not rb_rules or "readback" not in responses:
            readback_ok = False
            checks.append({
                "step": "readback",
                "ok": False,
                "detail": "authoritative readback wajib ada untuk verifikasi perubahan state",
            })
        else:
            readback_ok = _run_group("readback", rb_rules)

    # Semantic distinction:
    # 1. If baseline + probe + replay + readback all pass -> VERIFIED_FINDING
    # 2. If probe passed once, but replay failed -> HYPOTHESIS (flaky, never READY)
    # 3. If probe failed and status is 401/403/404 or normal_assertions matched -> NORMAL_BEHAVIOR
    # 4. Otherwise -> HYPOTHESIS (unproven)
    probe_status = int(primary.get("status") or 0)
    if baseline_ok and probe_ok and replay_ok and readback_ok:
        verdict = STATUS_VERIFIED
        summary = f"Terverifikasi secara semantik ({oracle_kind}): probe, replay, dan readback lulus."
    elif probe_ok and not replay_ok:
        verdict = STATUS_HYPOTHESIS
        summary = "Sinyal awal muncul tetapi replay tidak konsisten (flaky); tetap sebagai HYPOTHESIS."
    elif probe_ok and readback_required and not readback_ok:
        verdict = STATUS_HYPOTHESIS
        summary = "Endpoint mengembalikan sukses tetapi authoritative readback tidak membuktikan perubahan state."
    elif not probe_ok and (normal_matched or probe_status in (401, 403, 404)):
        verdict = STATUS_NORMAL
        summary = f"Perilaku normal terkonfirmasi (status={probe_status}); kontrol akses atau batas trust ditegakkan."
    elif not baseline_ok:
        verdict = STATUS_INCONCLUSIVE
        summary = "Prekondisi baseline tidak terpenuhi; hasil tidak konklusif."
    else:
        verdict = STATUS_HYPOTHESIS
        summary = "Belum ada bukti pelanggaran batas otorisasi yang cukup."

    return {
        "verdict": verdict,
        "oracle_kind": oracle_kind,
        "passed": verdict == STATUS_VERIFIED,
        "baseline_ok": baseline_ok,
        "probe_ok": probe_ok,
        "replay_consistent": replay_ok,
        "readback_required": readback_required,
        "readback_confirmed": readback_ok if readback_required else True,
        "checks": checks,
        "summary": summary,
    }


def blockers(hypothesis: dict[str, Any], require_independent_skeptic: bool = True) -> list[str]:
    """Return every unmet gate preventing a hypothesis from becoming a READY report."""
    issues: list[str] = []
    oracle = hypothesis.get("oracle_result") or {}
    if not oracle:
        issues.append("belum ada hasil verifikasi oracle")
    else:
        if oracle.get("verdict") != STATUS_VERIFIED:
            issues.append(f"verdict oracle bukan VERIFIED_FINDING (saat ini: {oracle.get('verdict')})")
        if not oracle.get("replay_consistent"):
            issues.append("replay tidak konsisten atau belum lulus")
        if oracle.get("readback_required") and not oracle.get("readback_confirmed"):
            issues.append("authoritative readback perubahan state belum terkonfirmasi")

    if not hypothesis.get("evidence_refs"):
        issues.append("belum ada artefak bukti ter-redaksi dengan hash SHA-256")

    skeptic = hypothesis.get("skeptic_review") or {}
    if not skeptic:
        issues.append("belum ditinjau oleh role @skeptic")
    else:
        if skeptic.get("decision") != "APPROVE":
            issues.append(f"keputusan @skeptic bukan APPROVE (saat ini: {skeptic.get('decision')})")
        if require_independent_skeptic and skeptic.get("independent_model") is False:
            issues.append("@skeptic menggunakan model yang sama dengan @verifier")

    return issues
