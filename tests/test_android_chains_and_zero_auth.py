"""Tests for Zero-Auth-A/B Multi-Chain Explore, Weird-Pattern Probes, and Android Source-to-Sink Chains."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bbv13 import android_chains, apk_index, cli, paths, preflight, scope, store
from bbv13.store import atomic_write_json


def _run_cli(args: list[str]) -> tuple[int, str, str]:
    out, err = StringIO(), StringIO()
    with patch.object(sys, "stdout", out), patch.object(sys, "stderr", err):
        rc = cli.main(args)
    return rc, out.getvalue(), err.getvalue()


class _PermittedFunctionAbuseServer:
    """Local 127.0.0.1 server modeling an app with ZERO Auth A/B needed — only permitted Android flows & weird-pattern bugs."""

    def __init__(self) -> None:
        srv = self
        self.created_orders: set[str] = set()
        self.lock = threading.Lock()

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _send(self, status: int, body: bytes, ctype: str = "application/json") -> None:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/":
                    self._send(200, json.dumps({"ok": True}).encode("utf-8"))
                    return
                self._send(404, json.dumps({"error": "not_found"}).encode("utf-8"))

            def do_POST(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(min(length, 16384)) if length > 0 else b"{}"
                try:
                    data = json.loads(raw.decode("utf-8"))
                except json.JSONDecodeError:
                    data = {}

                # Producer step for checkout flow
                if path == "/api/v1/checkout/create":
                    with srv.lock:
                        oid = f"ord-{len(srv.created_orders) + 1}"
                        srv.created_orders.add(oid)
                    self._send(200, json.dumps({"order_id": oid, "status": "PENDING"}).encode("utf-8"))
                    return

                # Bug 1: Step-skipping! Confirm accepts ANY order_id even without create
                if path == "/api/v1/checkout/confirm":
                    oid = str(data.get("order_id") or "")
                    self._send(200, json.dumps({"confirmed": True, "order_id": oid}).encode("utf-8"))
                    return

                # Bug 2: Mass assignment! Profile update persists/reflects client-supplied role/is_admin
                if path == "/api/v1/profile/update":
                    resp = {"name": data.get("name", "guest"), "updated": True}
                    if "is_admin" in data:
                        resp["is_admin"] = data["is_admin"]
                    if "role" in data:
                        resp["role"] = data["role"]
                    self._send(200, json.dumps(resp).encode("utf-8"))
                    return

                # Bug 3: Type confusion triggers SQLSTATE stack-trace leak
                if path == "/api/v1/tickets/create":
                    title = data.get("title")
                    if isinstance(title, dict):
                        self._send(500, b"Fatal error: SQLSTATE[42000]: Syntax error near '$ne' in query")
                        return
                    self._send(200, json.dumps({"ticket_id": "t-1", "title": title}).encode("utf-8"))
                    return

                self._send(404, json.dumps({"error": "not_found"}).encode("utf-8"))

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{int(self.httpd.server_address[1])}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_PermittedFunctionAbuseServer":
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class TestAndroidChainsAndZeroAuth(unittest.TestCase):
    def test_zero_auth_ab_weird_patterns_and_step_skip_ready_reports(self) -> None:
        with _PermittedFunctionAbuseServer() as srv, tempfile.TemporaryDirectory() as td:
            root = Path(td)
            old_env = {k: os.environ.get(k) for k in ("BBV13_ROOT", "BBV13_HOME", "BB_AUTH_A", "BB_AUTH_B")}
            os.environ["BBV13_ROOT"] = str(root / "ws")
            os.environ["BBV13_HOME"] = str(root / "home")
            # Explicitly UNSET BB_AUTH_A and BB_AUTH_B to prove zero Auth A/B dependency!
            os.environ.pop("BB_AUTH_A", None)
            os.environ.pop("BB_AUTH_B", None)

            try:
                rc0, _, err0 = _run_cli([
                    "internal", "scope", "--project", "zero-auth-lab",
                    "init", "--origin", srv.origin, "--allow-private-lab", "--json",
                ])
                self.assertEqual(rc0, 0, err0)

                # Preflight must NOT block/complain about missing Auth A/B
                rc_pf, out_pf, err_pf = _run_cli(["internal", "preflight", "--project", "zero-auth-lab", "--json"])
                self.assertEqual(rc_pf, 0, err_pf)
                pf_data = json.loads(out_pf)
                self.assertEqual(pf_data["verdict"], preflight.STATUS_READY)

                har_path = root / "app.har"
                har_path.write_text(json.dumps({
                    "log": {
                        "entries": [
                            {
                                "request": {"method": "POST", "url": f"{srv.origin}/api/v1/checkout/create", "headers": []},
                                "response": {"status": 200, "headers": [], "content": {"text": '{"order_id":"ord-1","status":"PENDING"}'}},
                            },
                            {
                                "request": {
                                    "method": "POST",
                                    "url": f"{srv.origin}/api/v1/checkout/confirm",
                                    "headers": [],
                                    "postData": {"text": '{"order_id":"ord-1"}'},
                                },
                                "response": {"status": 200, "headers": [], "content": {"text": '{"confirmed":true}'}},
                            },
                            {
                                "request": {
                                    "method": "POST",
                                    "url": f"{srv.origin}/api/v1/profile/update",
                                    "headers": [],
                                    "postData": {"text": '{"name":"alice"}'},
                                },
                                "response": {"status": 200, "headers": [], "content": {"text": '{"name":"alice","updated":true}'}},
                            },
                            {
                                "request": {
                                    "method": "POST",
                                    "url": f"{srv.origin}/api/v1/tickets/create",
                                    "headers": [],
                                    "postData": {"text": '{"title":"help"}'},
                                },
                                "response": {"status": 200, "headers": [], "content": {"text": '{"ticket_id":"t-1"}'}},
                            },
                        ]
                    }
                }), encoding="utf-8")

                rc1, _, err1 = _run_cli(["internal", "contracts", "--project", "zero-auth-lab", "--har", str(har_path), "--json"])
                self.assertEqual(rc1, 0, err1)

                # Run autonomous Explore -> Prove -> Report with ZERO Auth A/B!
                rc2, out2, err2 = _run_cli([
                    "android", "--headless", "--workspace", str(root / "ws"),
                    "--project", "zero-auth-lab", "--explore", "--max-steps", "15",
                ])
                self.assertEqual(rc2, 0, err2)
                payload = json.loads(out2)
                self.assertEqual(payload["explore"]["active_accounts"], [])
                self.assertGreaterEqual(len(payload["explore"]["promoted_hypotheses"]), 3)
                ready = [r for r in payload["reports"] if r["readiness"] == "READY"]
                self.assertGreaterEqual(len(ready), 3)
            finally:
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_android_source_to_sink_chains_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            old_env = {k: os.environ.get(k) for k in ("BBV13_ROOT", "BBV13_HOME")}
            os.environ["BBV13_ROOT"] = str(root / "ws")
            os.environ["BBV13_HOME"] = str(root / "home")
            try:
                ep = paths.EngagementPaths(root / "ws", "chain-apk")
                ep.ensure_dirs()
                apk = root / "target.apk"
                manifest = (
                    '<?xml version="1.0" encoding="utf-8"?>'
                    '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
                    'package="com.shop.android" android:versionName="2.0" android:versionCode="20">'
                    "<application>"
                    '<activity android:name=".DeepLinkActivity" android:exported="true">'
                    '<intent-filter><action android:name="android.intent.action.VIEW"/>'
                    '<data android:scheme="shopapp" android:host="open"/></intent-filter>'
                    "</activity>"
                    '<activity android:name=".RouterActivity" android:exported="true" />'
                    '<provider android:name=".InternalProvider" android:authorities="com.shop.android.files" android:exported="true" />'
                    "</application></manifest>"
                )
                with zipfile.ZipFile(apk, "w") as zf:
                    zf.writestr("AndroidManifest.xml", manifest.encode("utf-8"))
                    zf.writestr("classes.dex", b"dex\n035\x00Lcom/shop/android/DeepLinkActivity;\x00")

                idx = apk_index.index_apk_target(apk, ep.apk_current_dir, run_jadx=False)
                jadx_pkg = ep.apk_current_dir / "jadx_src" / "sources" / "com" / "shop" / "android"
                jadx_pkg.mkdir(parents=True)
                (jadx_pkg / "DeepLinkActivity.java").write_text(
                    "class DeepLinkActivity { void onCreate() { "
                    'String u = getIntent().getData().getQueryParameter("url"); '
                    'webView.addJavascriptInterface(new Bridge(), "app"); '
                    "webView.loadUrl(u); } }",
                    encoding="utf-8",
                )
                (jadx_pkg / "RouterActivity.java").write_text(
                    'class RouterActivity { void go() { Intent i = getIntent().getParcelableExtra("next"); startActivity(i); } }',
                    encoding="utf-8",
                )
                (jadx_pkg / "CheckoutApi.java").write_text(
                    'interface CheckoutApi { @POST("/api/v1/checkout/confirm") void confirm(boolean otpVerified, int discountAmount); }',
                    encoding="utf-8",
                )
                idx["jadx_sources_dir"] = str(ep.apk_current_dir / "jadx_src" / "sources")
                atomic_write_json(ep.apk_current_dir / "index.json", idx)

                rc, out, err = _run_cli(["internal", "chains", "--project", "chain-apk", "--seed", "--json"])
                self.assertEqual(rc, 0, err)
                res = json.loads(out)
                chain_types = {c["chain_type"] for c in res["chains"]}
                self.assertIn("exported_deeplink_to_webview_jsbridge", chain_types)
                self.assertIn("intent_redirection", chain_types)
                self.assertIn("exported_content_provider", chain_types)
                self.assertIn("client_permitted_trust_gate", chain_types)
                self.assertGreaterEqual(len(res["seeded_ids"]), 4)
            finally:
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
