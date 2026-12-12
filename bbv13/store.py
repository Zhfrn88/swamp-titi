"""Atomic crash-safe engagement state, hypothesis queue, and evidence manifest store.

All files live canonically under `engagements/<slug>/` via EngagementPaths.
Writes always go to `.tmp` followed by `os.replace` so an unexpected crash never
corrupts `state.json` or hypothesis checkpoints.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import paths, redact

STATUS_PENDING = "PENDING"
STATUS_IN_PROGRESS = "IN_PROGRESS"
STATUS_VERIFIED = "VERIFIED_FINDING"
STATUS_NORMAL = "NORMAL_BEHAVIOR"
STATUS_HYPOTHESIS = "HYPOTHESIS"
STATUS_INCONCLUSIVE = "INCONCLUSIVE"
STATUS_PRUNED = "PRUNED"
STATUS_DEPRIORITIZED = "LOW_VALUE_DEPRIORITIZED"
STATUS_SUPPRESSED_LOW = "SUPPRESSED_LOW_IMPACT"
STATUS_BLOCKED_SCOPE = "BLOCKED_SCOPE"

TERMINAL_STATUSES = {
    STATUS_VERIFIED,
    STATUS_NORMAL,
    STATUS_PRUNED,
    STATUS_DEPRIORITIZED,
    STATUS_SUPPRESSED_LOW,
    STATUS_BLOCKED_SCOPE,
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def atomic_write_json(path: Path, payload: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class EngagementStore:
    """Manages state.json, hypotheses/H-XXX.json, and SHA-256 hashed redacted evidence."""

    def __init__(self, ep: paths.EngagementPaths):
        self.ep = ep
        self.ep.ensure_dirs()

    def load_state(self) -> dict[str, Any]:
        if not self.ep.state_file.is_file():
            state = {
                "version": 13,
                "project": self.ep.slug,
                "phase": "INIT",
                "created_at": _now_iso(),
                "updated_at": _now_iso(),
                "next_hid": 1,
                "steps_completed": 0,
                "pivots": [],
                "pruned": [],
                "history": [],
            }
            self.save_state(state)
            return state
        return json.loads(self.ep.state_file.read_text(encoding="utf-8"))

    def save_state(self, state: dict[str, Any]) -> Path:
        state["updated_at"] = _now_iso()
        return atomic_write_json(self.ep.state_file, state)

    def set_phase(self, phase: str, note: str = "") -> dict[str, Any]:
        state = self.load_state()
        state["phase"] = phase
        if note:
            state.setdefault("history", []).append({"ts": _now_iso(), "phase": phase, "note": note})
        self.save_state(state)
        return state

    def allocate_hid(self) -> str:
        state = self.load_state()
        num = int(state.get("next_hid") or 1)
        state["next_hid"] = num + 1
        self.save_state(state)
        return f"H-{num:03d}"

    def add_hypothesis(self, item: dict[str, Any]) -> dict[str, Any]:
        """Persist a new or updated hypothesis with normalized required fields."""
        hid = str(item.get("id") or "").strip() or self.allocate_hid()
        record: dict[str, Any] = {
            "id": hid,
            "title": str(item.get("title") or hid),
            "track": str(item.get("track") or "cross_tenant_api"),
            "endpoint": str(item.get("endpoint") or ""),
            "method": str(item.get("method") or "GET").upper(),
            "status": str(item.get("status") or STATUS_PENDING),
            "priority": float(item.get("priority", 50.0)),
            "attempts": int(item.get("attempts", 0)),
            "rationale": str(item.get("rationale") or ""),
            "evidence_refs": list(item.get("evidence_refs") or []),
            "verification_spec": item.get("verification_spec"),
            "oracle_result": item.get("oracle_result"),
            "skeptic_review": item.get("skeptic_review"),
            "duplicate_risk": item.get("duplicate_risk"),
            "impact_assessment": item.get("impact_assessment"),
            "exploration_trace": item.get("exploration_trace"),
            "blockers": list(item.get("blockers") or []),
            "notes": list(item.get("notes") or []),
            "created_at": str(item.get("created_at") or _now_iso()),
            "updated_at": _now_iso(),
        }
        atomic_write_json(self.ep.hypothesis_file(hid), record)
        return record

    def load_hypothesis(self, hid: str) -> dict[str, Any] | None:
        fp = self.ep.hypothesis_file(hid)
        if not fp.is_file():
            return None
        return json.loads(fp.read_text(encoding="utf-8"))

    def save_hypothesis(self, record: dict[str, Any]) -> Path:
        record["updated_at"] = _now_iso()
        return atomic_write_json(self.ep.hypothesis_file(record["id"]), record)

    def list_hypotheses(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if not self.ep.hypotheses_dir.is_dir():
            return out
        for fp in sorted(self.ep.hypotheses_dir.glob("*.json")):
            if fp.name.endswith(".tmp"):
                continue
            try:
                out.append(json.loads(fp.read_text(encoding="utf-8")))
            except (OSError, json.JSONDecodeError):
                continue
        return out

    def recover_in_progress(self) -> list[str]:
        """Reset crashed IN_PROGRESS hypotheses back to PENDING on resume."""
        recovered: list[str] = []
        for h in self.list_hypotheses():
            if h.get("status") == STATUS_IN_PROGRESS:
                h["status"] = STATUS_PENDING
                h.setdefault("notes", []).append("dipulihkan dari sesi sebelumnya (crash-resume)")
                self.save_hypothesis(h)
                recovered.append(h["id"])
        return recovered

    def save_evidence(self, hid: str, name: str, payload: Any,
                      extra_secrets: list[str] | None = None) -> dict[str, Any]:
        """Save redacted evidence artifact and record its SHA-256 hash in manifest.json."""
        ev_dir = self.ep.hypothesis_evidence_dir(hid)
        ev_dir.mkdir(parents=True, exist_ok=True)
        safe_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in name)
        if not safe_name.endswith(".json"):
            safe_name += ".json"
        clean = redact.redact_data(payload, extra_secrets=extra_secrets)
        raw_bytes = (json.dumps(clean, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        target = ev_dir / safe_name
        tmp = target.with_suffix(target.suffix + ".tmp")
        tmp.write_bytes(raw_bytes)
        os.replace(tmp, target)

        digest = sha256_bytes(raw_bytes)
        manifest_path = ev_dir / "manifest.json"
        manifest: dict[str, Any] = {"hypothesis": hid, "artifacts": {}}
        if manifest_path.is_file():
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass
        entry = {
            "file": safe_name,
            "path": str(target),
            "sha256": digest,
            "bytes": len(raw_bytes),
            "saved_at": _now_iso(),
        }
        manifest.setdefault("artifacts", {})[safe_name] = entry
        atomic_write_json(manifest_path, manifest)
        return entry

    def append_audit(self, event: str, data: dict[str, Any]) -> None:
        self.ep.audit_log_file.parent.mkdir(parents=True, exist_ok=True)
        row = {"ts": _now_iso(), "event": event, **redact.redact_data(data)}
        with self.ep.audit_log_file.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    def summary(self) -> dict[str, Any]:
        state = self.load_state()
        hyps = self.list_hypotheses()
        counts: dict[str, int] = {}
        for h in hyps:
            st = str(h.get("status") or STATUS_PENDING)
            counts[st] = counts.get(st, 0) + 1
        reports = sorted(p.name for p in self.ep.reports_dir.glob("*.md")) if self.ep.reports_dir.is_dir() else []
        return {
            "project": self.ep.slug,
            "phase": state.get("phase", "INIT"),
            "steps_completed": state.get("steps_completed", 0),
            "total_hypotheses": len(hyps),
            "counts": counts,
            "reports": reports,
        }
