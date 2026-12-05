"""Local authorized QA test fixture server (`127.0.0.1` only) for BB V13 E2E verification.

Implements deterministic multi-tenant API scenarios to verify that BB V13 accurately
distinguishes:
  - Verified boundary defects (cross-tenant read, cross-tenant write + readback, trust diff)
  - Normal server behavior (safe public 200 OK, enforced 403 Forbidden)
  - Flaky / non-reproducible signals (kept as HYPOTHESIS and blocked from READY reports)
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

TOKEN_A = "Bearer lab-token-account-a"
TOKEN_B = "Bearer lab-token-account-b"


class LabState:
    """In-memory deterministic state for local QA tests."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.reset()

    def reset(self) -> None:
        with self.lock:
            self.orders: dict[str, dict[str, Any]] = {
                "ord-300": {"id": "ord-300", "owner": "user_b", "title": "Original Order B"},
            }
            self.dynamic_orders: dict[str, dict[str, Any]] = {}
            self.order_seq = 0
            self.loyalty_discount = 0
            self.loyalty_burns = 0
            self.flaky_hits = 0


def _make_handler(state: LabState, simulate_akamai_block: bool = False):
    class LabHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _send_akamai_block(self) -> None:
            body = b"<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD><BODY>Reference #18.deadbeef</BODY></HTML>"
            self.send_response(403)
            self.send_header("Server", "AkamaiGHost")
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length") or "0")
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, 65536))
            try:
                data = json.loads(raw.decode("utf-8"))
                return data if isinstance(data, dict) else {}
            except json.JSONDecodeError:
                return {}

        def _caller(self) -> str | None:
            auth = self.headers.get("Authorization") or ""
            if auth == TOKEN_A:
                return "user_a"
            if auth == TOKEN_B:
                return "user_b"
            return None

        def do_GET(self) -> None:  # noqa: N802
            if simulate_akamai_block:
                self._send_akamai_block()
                return
            caller = self._caller()
            path = self.path.split("?", 1)[0]

            if path == "/":
                self._send_json(200, {"service": "lab_v13", "ok": True})
                return

            # Scenario 4 (TN): Public safe catalog returns 200 OK with non-sensitive data
            if path == "/api/v2/public/catalog":
                self._send_json(200, {"owner": "public", "is_public": True, "items": ["starter", "pro"]})
                return

            if caller is None:
                self._send_json(401, {"error": "unauthorized"})
                return

            # V13.2 dynamic order readback for multi-step chain test
            if path.startswith("/api/v2/orders/"):
                oid = path.rsplit("/", 1)[-1]
                with state.lock:
                    rec = state.dynamic_orders.get(oid)
                if rec is None:
                    self._send_json(404, {"error": "order_not_found"})
                    return
                self._send_json(200, dict(rec))
                return

            # V13.2 loyalty basket readback for 2-request idempotency test
            if path == "/api/v2/loyalty/basket":
                with state.lock:
                    self._send_json(200, {"burns": state.loyalty_burns, "total_discount": state.loyalty_discount})
                return

            # Scenario 1 (TP): Missing tenant ownership check on invoice read
            if path == "/api/v2/tenants/tenant-b/invoices/inv-200":
                self._send_json(
                    200,
                    {"id": "inv-200", "owner": "user_b", "amount": 4900, "canary": "INV-B-CANARY-991"},
                )
                return

            # Scenario 2 readback target: Order state read
            if path == "/api/v2/tenants/tenant-b/orders/ord-300":
                if caller != "user_b":
                    self._send_json(403, {"error": "forbidden"})
                    return
                with state.lock:
                    self._send_json(200, dict(state.orders["ord-300"]))
                return

            # Scenario 5 (TN): Properly enforced tenant boundary (403 for user_a)
            if path == "/api/v2/tenants/tenant-b/settings":
                if caller != "user_b":
                    self._send_json(403, {"error": "tenant_isolation_enforced"})
                    return
                self._send_json(200, {"owner": "user_b", "mfa_required": True})
                return

            # Scenario 6 (Hypothesis-only): Flaky endpoint (odd hits 200, even replay hits 403)
            if path == "/api/v2/flaky/report":
                with state.lock:
                    state.flaky_hits += 1
                    hit = state.flaky_hits
                if hit % 2 == 1:
                    self._send_json(200, {"owner": "user_b", "note": "transient-signal"})
                else:
                    self._send_json(403, {"error": "forbidden_on_replay"})
                return

            self._send_json(404, {"error": "not_found"})

        def do_PATCH(self) -> None:  # noqa: N802
            caller = self._caller()
            path = self.path.split("?", 1)[0]
            if caller is None:
                self._send_json(401, {"error": "unauthorized"})
                return

            # Scenario 2 (TP): Missing ownership check on state mutation
            if path == "/api/v2/tenants/tenant-b/orders/ord-300":
                body = self._read_json()
                new_title = str(body.get("title") or "")
                with state.lock:
                    state.orders["ord-300"]["title"] = new_title
                    snapshot = dict(state.orders["ord-300"])
                self._send_json(200, {"updated": True, "order": snapshot})
                return

            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            caller = self._caller()
            path = self.path.split("?", 1)[0]
            if caller is None:
                self._send_json(401, {"error": "unauthorized"})
                return

            # Scenario 3 (TP): Mobile/3P identity trust boundary accepts unverified client header
            if path == "/api/v2/oauth/mobile-exchange":
                body = self._read_json()
                claimed_role = str(body.get("claimed_role") or "standard")
                trust_hdr = self.headers.get("X-Mobile-Trust-Claim") or ""
                if trust_hdr == "provider-verified-admin" and claimed_role == "org_admin":
                    self._send_json(200, {"scope": "org:admin", "elevated": True, "caller": caller})
                else:
                    self._send_json(200, {"scope": "user:read", "elevated": False, "caller": caller})
                return

            # V13.2 multi-step chain: createOrder -> initiate payment with client-supplied amount
            if path == "/api/v2/orders/create":
                with state.lock:
                    state.order_seq += 1
                    oid = f"ord-dyn-{state.order_seq}"
                    rec = {"order_id": oid, "owner": caller, "expected_amount": 500, "paid_amount": 0, "status": "PENDING"}
                    state.dynamic_orders[oid] = rec
                self._send_json(200, dict(rec))
                return

            if path == "/api/v2/payments/initiate":
                body = self._read_json()
                oid = str(body.get("order_id") or "")
                amt = int(body.get("amount") or 0)
                with state.lock:
                    rec = state.dynamic_orders.get(oid)
                    if rec is None:
                        self._send_json(404, {"error": "order_not_found"})
                        return
                    rec["paid_amount"] = amt
                    rec["status"] = "PAID"
                    snap = dict(rec)
                self._send_json(200, {"initiated": True, "order": snap})
                return

            # V13.2 controlled idempotency fixture: missing idempotency key allows double discount
            if path == "/api/v2/loyalty/burnpoints":
                body = self._read_json()
                discount = int(body.get("discount") or 100)
                with state.lock:
                    state.loyalty_burns += 1
                    state.loyalty_discount += discount
                    snap = {"burns": state.loyalty_burns, "total_discount": state.loyalty_discount}
                self._send_json(200, {"applied": True, **snap})
                return

            self._send_json(404, {"error": "not_found"})

    return LabHandler


class LocalLabServer:
    """Context manager running the local 127.0.0.1 fixture server on an ephemeral port."""

    def __init__(self, port: int = 0, simulate_akamai_block: bool = False):
        self.state = LabState()
        self.httpd = ThreadingHTTPServer(
            ("127.0.0.1", port),
            _make_handler(self.state, simulate_akamai_block=simulate_akamai_block),
        )
        self.port = int(self.httpd.server_address[1])
        self.origin = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def start(self) -> "LocalLabServer":
        self._thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def __enter__(self) -> "LocalLabServer":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()
