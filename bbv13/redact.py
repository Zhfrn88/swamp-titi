"""Credential and PII redaction + env-only secret resolution.

No raw Bearer token, Cookie, JWT, or secret value may be written to disk artifacts.
"""
from __future__ import annotations

import os
import re
from typing import Any

SENSITIVE_HEADER_KEYS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-refresh-token",
    "x-session-token",
    "x-csrf-token",
    "x-xsrf-token",
}

TEXT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(authorization\s*[:=]\s*)(bearer|basic|token|digest)?\s*[^\s\"',;}]+"),
     r"\1\2 [REDACTED]"),
    (re.compile(r"(?i)((?:set-)?cookie\s*[:=]\s*)[^\r\n]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(\"(?:access_token|refresh_token|id_token|client_secret|password|passwd|secret|api_key|apikey|token|session_token)\"\s*:\s*\")[^\"]+(\")"),
     r"\1[REDACTED]\2"),
    (re.compile(r"(?i)(\b(?:password|passwd|client_secret|refresh_token|access_token|id_token|api[_-]?key|secret)\s*[:=]\s*[\"']?)[^\s\"',;}]+"),
     r"\1[REDACTED]"),
    (re.compile(r"(?i)([?&](?:token|auth|session|session_id|sig|signature|api_key|apikey|access_token|refresh_token|id_token|client_secret)=)[^&#\s\"']+"),
     r"\1[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{5,}\b"),
     "[JWT-REDACTED]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[GH-TOKEN-REDACTED]"),
    (re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b"), "[STRIPE-KEY-REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[AWS-KEY-REDACTED]"),
]

SENSITIVE_JSON_KEYS = re.compile(
    r"(?i)^(authorization|cookie|set-cookie|password|passwd|secret|client_secret|"
    r"access_token|refresh_token|id_token|session_token|token|api[_-]?key|private_key)$"
)


def redact_text(text: Any, limit: int = 8000, extra_secrets: list[str] | None = None) -> str:
    """Redact credentials from free text before saving or logging."""
    out = str(text or "")
    for secret in extra_secrets or []:
        if secret and len(secret) >= 6:
            out = out.replace(secret, "[SECRET-REDACTED]")
    for pattern, repl in TEXT_PATTERNS:
        out = pattern.sub(repl, out)
    if limit > 0 and len(out) > limit:
        return out[:limit] + "...[truncated]"
    return out


def redact_headers(headers: dict[str, Any] | None, extra_secrets: list[str] | None = None) -> dict[str, str]:
    """Redact sensitive HTTP headers while preserving header presence."""
    clean: dict[str, str] = {}
    for k, v in (headers or {}).items():
        key = str(k)
        if key.lower() in SENSITIVE_HEADER_KEYS:
            clean[key] = "[REDACTED]"
        else:
            clean[key] = redact_text(str(v), limit=1024, extra_secrets=extra_secrets)
    return clean


def redact_data(value: Any, extra_secrets: list[str] | None = None) -> Any:
    """Recursively redact sensitive keys and token strings inside JSON-like structures."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            ks = str(k)
            if SENSITIVE_JSON_KEYS.match(ks):
                out[ks] = "[REDACTED]"
            else:
                out[ks] = redact_data(v, extra_secrets=extra_secrets)
        return out
    if isinstance(value, list):
        return [redact_data(item, extra_secrets=extra_secrets) for item in value]
    if isinstance(value, str):
        return redact_text(value, limit=0, extra_secrets=extra_secrets)
    return value


def resolve_headers_env(headers_env: dict[str, str] | None,
                        static_headers: dict[str, str] | None = None) -> tuple[dict[str, str], list[str]]:
    """Resolve HTTP headers from environment variables; returns (headers, resolved_secret_values).

    Missing env var raises ValueError immediately rather than silently sending unauthenticated traffic.
    """
    headers: dict[str, str] = {}
    secrets: list[str] = []
    for name, val in (static_headers or {}).items():
        sval = str(val)
        if "\n" in sval or "\r" in sval:
            raise ValueError(f"header {name!r} mengandung newline")
        headers[str(name)] = sval
    for name, env_name in (headers_env or {}).items():
        if not isinstance(name, str) or not isinstance(env_name, str):
            raise ValueError("headers_env harus pasangan string header -> ENV_VAR")
        val = os.environ.get(env_name)
        if not val:
            raise ValueError(f"env {env_name} belum diset (kredensial wajib lewat environment variable)")
        if "\n" in val or "\r" in val:
            raise ValueError(f"env {env_name} mengandung newline")
        headers[name] = val
        secrets.append(val)
        # Also record raw token portion after "Bearer " / "Token " for thorough redaction.
        parts = val.split(None, 1)
        if len(parts) == 2 and len(parts[1]) >= 6:
            secrets.append(parts[1])
    return headers, secrets
