"""Scope-enforced HTTP client with redaction, redirect firewall, and budget guard.

All live HTTP verification traffic in BB V13 Android passes through GuardedClient so
that third-party hosts, non-authorized origins, and private IPs cannot be contacted
outside the active ScopePolicy.
"""
from __future__ import annotations

import http.client
import json
import socket
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

from . import redact
from .scope import IN_SCOPE_TARGET, ScopePolicy, is_private_host


class ScopeBlockedError(RuntimeError):
    def __init__(self, url: str, category: str, reason: str):
        self.url = url
        self.category = category
        self.reason = reason
        super().__init__(f"[{category}] {url}: {reason}")


class BudgetExceededError(RuntimeError):
    pass


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Never auto-follow redirects; return 3xx responses directly for scope inspection."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass
class HttpResponse:
    method: str
    url: str
    status: int
    headers: dict[str, str]
    body_text: str
    json_body: Any
    elapsed_ms: int
    redacted_request: dict[str, Any]
    redacted_response: dict[str, Any]

    def to_evidence_dict(self) -> dict[str, Any]:
        return {
            "request": self.redacted_request,
            "response": self.redacted_response,
            "elapsed_ms": self.elapsed_ms,
        }


def _check_dns_not_private(url: str, policy: ScopePolicy) -> None:
    """Prevent DNS rebinding to private/loopback addresses when allow_private_lab is False."""
    if policy.allow_private_lab:
        return
    host = (urlparse(url).hostname or "").strip()
    if not host:
        return
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return
    for info in infos:
        addr = info[4][0]
        if is_private_host(addr):
            raise ScopeBlockedError(
                url,
                "DENIED",
                f"DNS hostname {host!r} mengarah ke alamat privat/loopback ({addr})",
            )


class GuardedClient:
    """HTTP client enforcing ScopePolicy, per-unit request budget, rate limit, and redaction."""

    def __init__(
        self,
        policy: ScopePolicy,
        audit_log: Path | None = None,
        timeout: float = 15.0,
    ):
        self.policy = policy
        self.audit_log = audit_log
        self.timeout = timeout
        self._lock = threading.Lock()
        self._counts: dict[str, int] = {}
        self._last_ts: float = 0.0
        self._opener = urllib.request.build_opener(_NoRedirectHandler())

    def _record_audit(self, entry: dict[str, Any]) -> None:
        if self.audit_log is None:
            return
        payload = {"ts": datetime.now(timezone.utc).isoformat(), **entry}
        line = json.dumps(payload, ensure_ascii=False) + "\n"
        with self._lock:
            self.audit_log.parent.mkdir(parents=True, exist_ok=True)
            with self.audit_log.open("a", encoding="utf-8") as fh:
                fh.write(line)

    def _reserve_budget_and_pace(self, unit_id: str, skip_rate_limit: bool = False) -> None:
        wait = 0.0
        with self._lock:
            used = self._counts.get(unit_id, 0)
            if used >= self.policy.max_requests_per_hypothesis:
                raise BudgetExceededError(
                    f"budget request unit {unit_id!r} tercapai ({used}/{self.policy.max_requests_per_hypothesis})"
                )
            self._counts[unit_id] = used + 1
            if not skip_rate_limit and self.policy.min_interval_ms > 0 and self._last_ts > 0:
                now = time.monotonic()
                wait = (self.policy.min_interval_ms / 1000.0) - (now - self._last_ts)
            self._last_ts = time.monotonic() + max(0.0, wait)
        if wait > 0:
            time.sleep(wait)

    def _send_single_hop(
        self,
        verb: str,
        url: str,
        *,
        unit_id: str,
        headers: dict[str, str],
        body_bytes: bytes | None,
        skip_rate_limit: bool,
    ) -> tuple[int, dict[str, str], bytes, int]:
        category, reason = self.policy.classify_url(url)
        if category != IN_SCOPE_TARGET:
            self._record_audit({
                "event": "scope_blocked",
                "unit_id": unit_id,
                "method": verb,
                "url": url,
                "category": category,
                "reason": reason,
            })
            raise ScopeBlockedError(url, category, reason)

        _check_dns_not_private(url, self.policy)
        self._reserve_budget_and_pace(unit_id, skip_rate_limit=skip_rate_limit)

        req = urllib.request.Request(url=url, data=body_bytes, headers=headers, method=verb)
        t0 = time.monotonic()
        status = 0
        resp_headers: dict[str, str] = {}
        raw_resp = b""
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                status = int(resp.status)
                resp_headers = {k: v for k, v in resp.headers.items()}
                raw_resp = resp.read(256 * 1024)
        except urllib.error.HTTPError as err:
            try:
                status = int(err.code)
                resp_headers = {k: v for k, v in (err.headers.items() if err.headers else [])}
                raw_resp = err.read(256 * 1024) if err.fp else b""
            finally:
                err.close()
        except http.client.HTTPException as exc:
            # Convert HTTPException (not a subclass of OSError!) into OSError so callers handle drops cleanly
            raise OSError(f"HTTP transport error ({type(exc).__name__}): {exc}") from exc
        elapsed_ms = int((time.monotonic() - t0) * 1000)
        return status, resp_headers, raw_resp, elapsed_ms

    def request(
        self,
        method: str,
        url: str,
        *,
        unit_id: str = "global",
        headers: dict[str, str] | None = None,
        headers_env: dict[str, str] | None = None,
        json_body: Any = None,
        raw_body: str | bytes | None = None,
        extra_secrets: list[str] | None = None,
        skip_rate_limit: bool = False,
        follow_in_scope_redirects: bool | None = None,
        max_redirects: int = 5,
    ) -> HttpResponse:
        verb = str(method or "GET").upper().strip()
        resolved_headers, env_secrets = redact.resolve_headers_env(headers_env, headers)
        secrets = list(extra_secrets or []) + env_secrets

        body_bytes: bytes | None = None
        if json_body is not None:
            body_bytes = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            if not any(k.lower() == "content-type" for k in resolved_headers):
                resolved_headers["Content-Type"] = "application/json"
        elif raw_body is not None:
            body_bytes = raw_body.encode("utf-8") if isinstance(raw_body, str) else bytes(raw_body)

        follow_redirects = (
            self.policy.allow_in_scope_redirects
            if follow_in_scope_redirects is None
            else bool(follow_in_scope_redirects)
        )
        cur_verb = verb
        cur_url = url
        cur_body = body_bytes
        total_elapsed = 0
        hops = 0

        while True:
            status, resp_headers, raw_resp, elapsed_ms = self._send_single_hop(
                cur_verb,
                cur_url,
                unit_id=unit_id,
                headers=resolved_headers,
                body_bytes=cur_body,
                skip_rate_limit=skip_rate_limit,
            )
            total_elapsed += elapsed_ms
            loc = next((v for k, v in resp_headers.items() if k.lower() == "location"), "")
            if follow_redirects and status in (301, 302, 303, 307, 308) and loc and hops < max_redirects:
                next_url = urljoin(cur_url, loc)
                hops += 1
                if status in (301, 302, 303) and cur_verb not in ("GET", "HEAD"):
                    cur_verb = "GET"
                    cur_body = None
                cur_url = next_url
                continue
            break

        elapsed_ms = total_elapsed
        url = cur_url
        verb = cur_verb

        body_text = raw_resp.decode("utf-8", errors="replace")
        parsed_json: Any = None
        try:
            parsed_json = json.loads(body_text) if body_text.strip() else None
        except json.JSONDecodeError:
            parsed_json = None

        req_body_redacted = (
            redact.redact_data(json_body, extra_secrets=secrets)
            if json_body is not None
            else redact.redact_text(body_bytes.decode("utf-8", errors="replace") if body_bytes else "", extra_secrets=secrets)
        )
        redacted_req = {
            "method": verb,
            "url": redact.redact_text(url, limit=2048, extra_secrets=secrets),
            "headers": redact.redact_headers(resolved_headers, extra_secrets=secrets),
            "body": req_body_redacted,
        }
        redacted_resp = {
            "status": status,
            "headers": redact.redact_headers(resp_headers, extra_secrets=secrets),
            "body": (
                redact.redact_data(parsed_json, extra_secrets=secrets)
                if parsed_json is not None
                else redact.redact_text(body_text, limit=8000, extra_secrets=secrets)
            ),
        }
        self._record_audit({
            "event": "http_request",
            "unit_id": unit_id,
            "method": verb,
            "url": redacted_req["url"],
            "status": status,
            "elapsed_ms": elapsed_ms,
        })
        return HttpResponse(
            method=verb,
            url=url,
            status=status,
            headers=resp_headers,
            body_text=body_text,
            json_body=parsed_json,
            elapsed_ms=elapsed_ms,
            redacted_request=redacted_req,
            redacted_response=redacted_resp,
        )
