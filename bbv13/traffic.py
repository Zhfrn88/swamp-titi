"""Scoped HTTPS traffic & HAR importer with automatic redaction and static correlation.

Works out-of-the-box with `.har` files (zero external dependencies) and provides
scoped `mitmdump` command generation when `mitmdump` is installed.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import doctor, redact
from . import scope as scope_mod
from .store import atomic_write_json


def _headers_list_to_dict(raw_headers: list[dict[str, Any]] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in raw_headers or []:
        name = str(item.get("name") or "").strip()
        if name:
            out[name] = str(item.get("value") or "")
    return out


def import_har(
    har_path: Path,
    out_dir: Path,
    *,
    scope_policy: scope_mod.ScopePolicy | None = None,
    api_map: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Parse a `.har` archive, classify against ScopePolicy, redact secrets, and correlate endpoints."""
    har_path = Path(har_path).resolve()
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    raw = json.loads(har_path.read_text(encoding="utf-8"))
    entries = (raw.get("log") or {}).get("entries") or []

    static_paths = set()
    for r in (api_map or {}).get("retrofit_routes") or []:
        static_paths.add(str(r.get("path") or ""))

    in_scope_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    third_party_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    third_party_origins: set[str] = set()

    def _is_richer(new_rec: dict[str, Any], old_rec: dict[str, Any]) -> bool:
        old_s = int(old_rec.get("status") or 0)
        new_s = int(new_rec.get("status") or 0)
        old_unauth = old_s in (0, 401, 403)
        new_ok = 200 <= new_s < 400
        if old_unauth and new_ok:
            return True
        return len(new_rec.get("response_body_preview") or "") > len(old_rec.get("response_body_preview") or "") and new_ok

    for entry in entries:
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        method = str(req.get("method") or "GET").upper()
        url = str(req.get("url") or "").strip()
        if not url:
            continue
        parsed = urlparse(url)
        if not parsed.hostname:
            continue

        req_headers = _headers_list_to_dict(req.get("headers"))
        resp_headers = _headers_list_to_dict(resp.get("headers"))
        status = int(resp.get("status") or 0)
        post_text = str((req.get("postData") or {}).get("text") or "")
        resp_text = str((resp.get("content") or {}).get("text") or "")

        auth_header_names = sorted(
            k for k in req_headers if k.lower() in redact.SENSITIVE_HEADER_KEYS
        )
        redacted_req_h = redact.redact_headers(req_headers)
        redacted_resp_h = redact.redact_headers(resp_headers)

        if scope_policy is not None:
            category, reason = scope_policy.classify_url(url)
        else:
            category, reason = scope_mod.THIRD_PARTY_OBSERVED, "scope_policy belum diset"

        key = (method, f"{parsed.scheme}://{parsed.netloc}{parsed.path}")
        record = {
            "method": method,
            "url": redact.redact_text(url, limit=2048),
            "path": parsed.path or "/",
            "status": status,
            "scope_category": category,
            "scope_reason": reason,
            "auth_headers_present": auth_header_names,
            "matched_static_api": (parsed.path or "/") in static_paths,
            "request_headers": redacted_req_h,
            "response_headers": redacted_resp_h,
            "request_body_preview": redact.redact_text(post_text, limit=1000),
            "response_body_preview": redact.redact_text(resp_text, limit=1000),
        }

        if category == scope_mod.IN_SCOPE_TARGET:
            prev = in_scope_by_key.get(key)
            if prev is None or _is_richer(record, prev):
                in_scope_by_key[key] = record
        else:
            prev_tp = third_party_by_key.get(key)
            if prev_tp is None or _is_richer(record, prev_tp):
                third_party_by_key[key] = record
            try:
                norm = scope_mod.normalize_origin(url)
                third_party_origins.add(norm)
                if scope_policy is not None:
                    scope_policy.record_third_party(norm)
            except ValueError:
                pass

    in_scope_endpoints = list(in_scope_by_key.values())
    third_party_endpoints = list(third_party_by_key.values())

    result = {
        "source_har": str(har_path),
        "total_entries": len(entries),
        "in_scope_count": len(in_scope_endpoints),
        "third_party_count": len(third_party_endpoints),
        "third_party_origins": sorted(third_party_origins),
        "in_scope_endpoints": in_scope_endpoints,
        "third_party_endpoints": third_party_endpoints,
    }
    atomic_write_json(out_dir / "endpoints_live.json", result)
    return result


def build_mitmdump_command(
    port: int,
    out_flow_file: Path,
    allow_hosts: list[str] | None = None,
) -> list[str]:
    """Build cross-platform argv for scoped `mitmdump` capture (when installed)."""
    mitm = doctor.find_sdk_binary("mitmdump")
    if not mitm:
        raise FileNotFoundError("mitmdump tidak terpasang; gunakan import `.har` sebagai fallback")
    cmd = [mitm, "-p", str(port), "-w", str(out_flow_file), "--set", "flow_detail=1"]
    for host in allow_hosts or []:
        clean = str(host).strip()
        if clean:
            cmd += ["--allow-hosts", clean]
    return cmd
