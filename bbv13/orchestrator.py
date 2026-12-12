"""Autonomous priority-queue orchestrator with pivoting, pruning, skeptic gate, and crash-resume.

Drives hypotheses through:
  PENDING -> IN_PROGRESS -> (VERIFIED_FINDING | NORMAL_BEHAVIOR | HYPOTHESIS | PRUNED | BLOCKED_SCOPE)

Key invariants:
  - Never wastes steps on LOW_VALUE_DEPRIORITIZED noise.
  - Pivots automatically when a hypothesis proves to be NORMAL_BEHAVIOR.
  - Prunes hypotheses that remain unproven after `max_attempts_per_hypothesis`.
  - Runs an independent skeptic review (`skeptic_model != verifier_model` when >=2 models exist)
    before marking a finding ready for report generation.
  - Checkpoints atomically after every single step so `--resume` picks up cleanly after a crash.
"""
from __future__ import annotations

import json
from typing import Any, Callable

from . import config as cfg_mod
from . import guard, llm, oracle
from . import scope as scope_mod
from . import store as store_mod
from . import verifier

SkepticFn = Callable[[dict[str, Any], cfg_mod.V13Config], dict[str, Any]]


def default_deterministic_skeptic(hyp: dict[str, Any], cfg: cfg_mod.V13Config) -> dict[str, Any]:
    """Strict local evidence audit used when running offline/deterministic verification."""
    verifier_model = cfg.roles.get("verifier", "")
    skeptic_model = cfg.roles.get("skeptic", "")
    independent = (not verifier_model or not skeptic_model) or (verifier_model != skeptic_model)

    ores = hyp.get("oracle_result") or {}
    reasons: list[str] = []
    approve = True

    if ores.get("verdict") != store_mod.STATUS_VERIFIED:
        approve = False
        reasons.append(f"verdict oracle bukan VERIFIED_FINDING ({ores.get('verdict')})")
    if not ores.get("replay_consistent"):
        approve = False
        reasons.append("replay belum konsisten")
    if ores.get("readback_required") and not ores.get("readback_confirmed"):
        approve = False
        reasons.append("authoritative readback belum membuktikan perubahan state")
    if not hyp.get("evidence_refs"):
        approve = False
        reasons.append("tidak ada bukti SHA-256 ter-redaksi")
    if cfg.assignment.require_independent_skeptic and not independent:
        approve = False
        reasons.append("model skeptic sama dengan verifier")

    return {
        "decision": "APPROVE" if approve else "REJECT",
        "reviewer_model": skeptic_model or "deterministic-local-skeptic",
        "verifier_model": verifier_model or "deterministic-local-verifier",
        "independent_model": independent,
        "reasons": reasons or ["seluruh assertion semantik, replay, readback, dan bukti ter-redaksi terpenuhi"],
    }


def omp_llm_skeptic(
    hyp: dict[str, Any],
    cfg: cfg_mod.V13Config,
    client: llm.OMPClient,
) -> dict[str, Any]:
    """Invoke the configured independent `@skeptic` model via headless OMP JSON mode."""
    base = default_deterministic_skeptic(hyp, cfg)
    if base["decision"] != "APPROVE":
        return base
    skeptic_model = cfg.roles.get("skeptic", "")
    if not skeptic_model:
        return base

    system = (
        "You are the independent BB V13 Android @skeptic reviewer. "
        "Audit the verification evidence strictly. Return ONLY JSON: "
        '{"decision": "APPROVE"|"REJECT", "reasons": ["..."]}.'
    )
    user_payload = {
        "id": hyp.get("id"),
        "title": hyp.get("title"),
        "track": hyp.get("track"),
        "endpoint": hyp.get("endpoint"),
        "oracle_result": hyp.get("oracle_result"),
        "duplicate_risk": hyp.get("duplicate_risk"),
    }
    run = client.ask_json("skeptic", skeptic_model, system, json.dumps(user_payload, ensure_ascii=False))
    if not run.items:
        return {
            **base,
            "decision": "REJECT",
            "gateway_error": bool(run.fatal_gateway_error),
            "reasons": [f"@skeptic LLM gagal memberikan verdict JSON: {run.error}"],
        }
    verdict = run.items[0]
    decision = str(verdict.get("decision") or "REJECT").upper()
    if decision not in ("APPROVE", "REJECT"):
        decision = "REJECT"
    return {
        "decision": decision,
        "reviewer_model": skeptic_model,
        "verifier_model": cfg.roles.get("verifier", ""),
        "independent_model": base["independent_model"],
        "reasons": list(verdict.get("reasons") or base["reasons"]),
    }


def _select_next_hypothesis(hyps: list[dict[str, Any]], max_attempts: int) -> dict[str, Any] | None:
    candidates = [
        h for h in hyps
        if h.get("status") in (store_mod.STATUS_PENDING, store_mod.STATUS_HYPOTHESIS, store_mod.STATUS_INCONCLUSIVE)
        and int(h.get("attempts") or 0) < max_attempts
        and isinstance(h.get("verification_spec"), dict)
    ]
    if not candidates:
        return None
    candidates.sort(key=lambda h: (-float(h.get("priority", 0.0)), int(h.get("attempts") or 0), h.get("id", "")))
    return candidates[0]


def run_autonomous_loop(
    st: store_mod.EngagementStore,
    policy: scope_mod.ScopePolicy,
    cfg: cfg_mod.V13Config,
    *,
    max_steps: int = 20,
    resume: bool = False,
    skeptic_fn: SkepticFn | None = None,
    use_llm_skeptic: bool = False,
) -> dict[str, Any]:
    """Run the autonomous prioritize -> verify -> pivot/prune -> skeptic -> checkpoint loop."""
    state = st.load_state()
    recovered: list[str] = []
    if resume:
        recovered = st.recover_in_progress()
        if recovered:
            state.setdefault("history", []).append({
                "phase": "RESUME",
                "recovered": recovered,
            })

    state["phase"] = "ORCHESTRATING"
    st.save_state(state)

    if skeptic_fn is not None:
        reviewer = skeptic_fn
    elif use_llm_skeptic:
        omp_client = llm.OMPClient(st.ep.cache_dir)
        reviewer = lambda h, c: omp_llm_skeptic(h, c, omp_client)
    else:
        reviewer = default_deterministic_skeptic

    max_attempts = cfg.assignment.max_attempts_per_hypothesis
    http_client = guard.GuardedClient(policy, audit_log=st.ep.audit_log_file)

    processed = 0
    verified = 0
    normal = 0
    pruned = 0
    blocked = 0
    pivots = 0
    step_log: list[dict[str, Any]] = []

    for _ in range(max(1, max_steps)):
        hyps = st.list_hypotheses()
        target = _select_next_hypothesis(hyps, max_attempts=max_attempts)
        if target is None:
            break

        hid = target["id"]
        target["status"] = store_mod.STATUS_IN_PROGRESS
        st.save_hypothesis(target)

        res = verifier.verify_hypothesis(st, policy, hid, client=http_client)
        processed += 1
        updated = st.load_hypothesis(hid)
        assert updated is not None
        verdict = updated["status"]

        if verdict == store_mod.STATUS_VERIFIED:
            review = reviewer(updated, cfg)
            updated["skeptic_review"] = review
            updated["blockers"] = oracle.blockers(
                updated,
                require_independent_skeptic=cfg.assignment.require_independent_skeptic,
            )
            st.save_hypothesis(updated)
            verified += 1
        elif verdict == store_mod.STATUS_NORMAL:
            normal += 1
            pivots += 1
            state = st.load_state()
            state.setdefault("pivots", []).append({
                "from": hid,
                "reason": "NORMAL_BEHAVIOR terkonfirmasi; pivot otomatis ke hipotesis prioritas berikutnya",
            })
            # If the hypothesis declared an explicit follow-up pivot spec, enqueue it once
            pivot_spec = (updated.get("verification_spec") or {}).get("on_normal_pivot")
            if isinstance(pivot_spec, dict) and not updated.get("_pivot_enqueued"):
                updated["_pivot_enqueued"] = True
                st.save_hypothesis(updated)
                new_h = st.add_hypothesis(pivot_spec)
                state["pivots"][-1]["enqueued"] = new_h["id"]
            st.save_state(state)
        elif verdict == store_mod.STATUS_BLOCKED_SCOPE:
            blocked += 1
        elif verdict in (store_mod.STATUS_HYPOTHESIS, store_mod.STATUS_INCONCLUSIVE):
            if int(updated.get("attempts") or 0) >= max_attempts:
                updated["status"] = store_mod.STATUS_PRUNED
                updated.setdefault("notes", []).append(
                    f"dihentikan otomatis (PRUNED) setelah {updated['attempts']} percobaan tanpa bukti deterministik"
                )
                updated["blockers"] = oracle.blockers(
                    updated,
                    require_independent_skeptic=cfg.assignment.require_independent_skeptic,
                )
                st.save_hypothesis(updated)
                pruned += 1
                state = st.load_state()
                state.setdefault("pruned", []).append(hid)
                st.save_state(state)

        state = st.load_state()
        state["steps_completed"] = int(state.get("steps_completed") or 0) + 1
        st.save_state(state)
        step_log.append({"id": hid, "status": updated["status"], "attempts": updated["attempts"]})

    state = st.load_state()
    state["phase"] = "COMPLETED" if _select_next_hypothesis(st.list_hypotheses(), max_attempts) is None else "PAUSED"
    st.save_state(state)

    return {
        "project": st.ep.slug,
        "phase": state["phase"],
        "recovered": recovered,
        "processed": processed,
        "verified": verified,
        "normal": normal,
        "pruned": pruned,
        "blocked_scope": blocked,
        "pivots": pivots,
        "steps": step_log,
    }
