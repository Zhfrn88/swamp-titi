"""HAR-Grounded API Contract & Chronological Flow Builder for BB V13.2 Android.

Converts an authorized `.har` recording (from 5 minutes of real app usage) into
`traffic/contracts.json`:
  - Exact observed in-scope endpoints with normalized path templates
  - Non-sensitive required custom headers (e.g. X-Store-Id, Content-Type) + auth header names
  - Request & response JSON field key schemas (values stripped/redacted)
  - Observed object identifier field names (orderId, basketId, cardId, etc.)
  - Chronological business flow sequence for multi-step chain construction
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from . import dedup, redact
from . import scope as scope_mod
from .store import atomic_write_json

STATIC_ASSET_EXT_RE = re.compile(
    r"\.(?:png|jpe?g|gif|svg|webp|ico|woff2?|ttf|otf|eot|css|map|mp4|webm)$",
    re.IGNORECASE,
)
ID_KEY_RE = re.compile(
    r"(?:(?:^|_)(?:id|uid|uuid|code|number)$|(?:order|basket|cart|user|account|tenant|member|loyalty|card|rma|invoice|payment|txn|voucher|promo)id$)",
    re.IGNORECASE,
)
SKIP_HEADERS = {
    "host",
    "content-length",
    "connection",
    "accept-encoding",
    "user-agent",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
    "sec-fetch-site",
    "sec-fetch-mode",
    "sec-fetch-dest",
    "accept-language",
}


def _extract_schema_keys(obj: Any, prefix: str = "", out: set[str] | None = None, id_keys: set[str] | None = None) -> tuple[list[str], list[str]]:
    keys = out if out is not None else set()
    ids = id_keys if id_keys is not None else set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            ks = str(k)
            ptr = f"{prefix}/{ks}"
            keys.add(ptr)
            if ID_KEY_RE.search(ks):
                ids.add(ptr)
            if isinstance(v, (dict, list)):
                _extract_schema_keys(v, ptr, keys, ids)
    elif isinstance(obj, list) and obj:
        _extract_schema_keys(obj[0], f"{prefix}/0", keys, ids)
    return sorted(keys), sorted(ids)


def _headers_list_to_dict(raw_headers: list[dict[str, Any]] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in raw_headers or []:
        name = str(item.get("name") or "").strip()
        if name and not name.startswith(":"):
            out[name] = str(item.get("value") or "")
    return out


def build_contracts_from_har(
    har_path: Path,
    out_file: Path,
    *,
    scope_policy: scope_mod.ScopePolicy | None = None,
) -> dict[str, Any]:
    """Build redacted in-scope API contracts and chronological flow sequence from a `.har` file."""
    har_path = Path(har_path).resolve()
    raw = json.loads(har_path.read_text(encoding="utf-8"))
    entries = (raw.get("log") or {}).get("entries") or []

    contracts_map: dict[tuple[str, str, str], dict[str, Any]] = {}
    chronological_flow: list[dict[str, Any]] = []
    skipped_out_of_scope = 0

    for idx, entry in enumerate(entries, start=1):
        req = entry.get("request") or {}
        resp = entry.get("response") or {}
        method = str(req.get("method") or "GET").upper()
        url = str(req.get("url") or "").strip()
        if not url:
            continue
        parsed = urlparse(url)
        if not parsed.hostname:
            continue

        if scope_policy is not None:
            cat, _ = scope_policy.classify_url(url)
            if cat != scope_mod.IN_SCOPE_TARGET:
                skipped_out_of_scope += 1
                continue

        origin = scope_mod.normalize_origin(url)
        tpl_path = dedup.normalize_endpoint_template(url)
        if STATIC_ASSET_EXT_RE.search(tpl_path):
            continue
        raw_path = parsed.path or "/"
        redacted_query = redact.redact_text(f"?{parsed.query}", limit=512) if parsed.query else ""
        sample_path = f"{raw_path}{redacted_query}" if redacted_query else raw_path
        status = int(resp.get("status") or 0)
        req_headers = _headers_list_to_dict(req.get("headers"))

        auth_headers = sorted(k for k in req_headers if k.lower() in redact.SENSITIVE_HEADER_KEYS)
        custom_headers: dict[str, str] = {}
        for k, v in req_headers.items():
            kl = k.lower()
            if kl in redact.SENSITIVE_HEADER_KEYS or kl in SKIP_HEADERS:
                continue
            custom_headers[k] = redact.redact_text(v, limit=256)

        query_keys = sorted(parse_qs(parsed.query).keys())

        req_json: Any = None
        form_keys: list[str] = []
        form_ids: list[str] = []
        post_data = req.get("postData") or {}
        post_text = str(post_data.get("text") or "").strip()
        mime_type = str(post_data.get("mimeType") or req_headers.get("Content-Type") or req_headers.get("content-type") or "").lower()
        if post_text:
            try:
                req_json = json.loads(post_text)
            except json.JSONDecodeError:
                req_json = None
                if "application/x-www-form-urlencoded" in mime_type or ("=" in post_text and "&" in post_text and not post_text.startswith("<")):
                    parsed_form = parse_qs(post_text, keep_blank_values=True)
                    form_keys = sorted(parsed_form.keys())
                    form_ids = sorted(k for k in form_keys if ID_KEY_RE.search(k))
        if not form_keys and isinstance(post_data.get("params"), list):
            for pitem in post_data["params"]:
                pname = str((pitem or {}).get("name") or "").strip()
                if pname:
                    form_keys.append(pname)
                    if ID_KEY_RE.search(pname):
                        form_ids.append(pname)
            form_keys = sorted(set(form_keys))
            form_ids = sorted(set(form_ids))

        resp_json: Any = None
        resp_text = str((resp.get("content") or {}).get("text") or "").strip()
        if resp_text:
            try:
                resp_json = json.loads(resp_text)
            except json.JSONDecodeError:
                resp_json = None

        req_schema, req_ids = _extract_schema_keys(req_json) if req_json is not None else ([], [])
        if form_keys:
            req_schema = sorted(set(req_schema) | {f"/form/{k}" for k in form_keys})
        if form_ids:
            req_ids = sorted(set(req_ids) | {f"/form/{k}" for k in form_ids})
        resp_schema, resp_ids = _extract_schema_keys(resp_json) if resp_json is not None else ([], [])

        key = (method, origin, tpl_path)
        existing = contracts_map.get(key)
        if existing is None:
            contracts_map[key] = {
                "method": method,
                "origin": origin,
                "path_template": tpl_path,
                "sample_path": sample_path,
                "content_type": mime_type.split(";", 1)[0].strip() if mime_type else "",
                "observed_statuses": sorted({status}),
                "auth_headers": auth_headers,
                "non_sensitive_headers": custom_headers,
                "query_params": query_keys,
                "request_form_keys": form_keys,
                "request_json_pointers": req_schema,
                "response_json_pointers": resp_schema,
                "request_id_pointers": req_ids,
                "response_id_pointers": resp_ids,
                "hits": 1,
            }
        else:
            existing["hits"] += 1
            existing["observed_statuses"] = sorted(set(existing["observed_statuses"]) | {status})
            existing["auth_headers"] = sorted(set(existing["auth_headers"]) | set(auth_headers))
            existing["query_params"] = sorted(set(existing["query_params"]) | set(query_keys))
            existing["request_form_keys"] = sorted(set(existing.get("request_form_keys") or []) | set(form_keys))
            existing["request_json_pointers"] = sorted(set(existing["request_json_pointers"]) | set(req_schema))
            existing["response_json_pointers"] = sorted(set(existing["response_json_pointers"]) | set(resp_schema))
            existing["request_id_pointers"] = sorted(set(existing["request_id_pointers"]) | set(req_ids))
            existing["response_id_pointers"] = sorted(set(existing["response_id_pointers"]) | set(resp_ids))
            if not existing.get("content_type") and mime_type:
                existing["content_type"] = mime_type.split(";", 1)[0].strip()

        chronological_flow.append({
            "seq": len(chronological_flow) + 1,
            "har_index": idx,
            "method": method,
            "origin": origin,
            "path_template": tpl_path,
            "status": status,
            "produces_ids": resp_ids[:10],
            "consumes_ids": req_ids[:10],
        })

    result = {
        "source_har": str(har_path),
        "in_scope_contracts": len(contracts_map),
        "skipped_out_of_scope": skipped_out_of_scope,
        "contracts": sorted(contracts_map.values(), key=lambda c: (c["origin"], c["path_template"], c["method"])),
        "chronological_flow": chronological_flow[:1000],
    }
    atomic_write_json(out_file, result)
    return result
