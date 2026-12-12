"""Tests covering V13.3 bug fixes, Impact/CVSS gate, and Two-Phase Explore -> Prove."""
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

from bbv13 import apk_index, cli, config as cfg_mod, contracts, dedup, explorer, guard, llm, oracle, paths, preflight, scope, seam_extract, store, traffic, verifier
from lab_v13.server import TOKEN_A, TOKEN_B, LocalLabServer


def _run_cli(args: list[str]) -> tuple[int, str, str]:
    out, err = StringIO(), StringIO()
    with patch.object(sys, "stdout", out), patch.object(sys, "stderr", err):
        rc = cli.main(args)
    return rc, out.getvalue(), err.getvalue()


class _OneTimeAndRedirectServer:
    """Local 127.0.0.1 server simulating one-time voucher mutations, root-only WAF, and redirects."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.seq = 0
        self.vouchers: dict[str, dict[str, object]] = {}

        srv = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def _send(self, status: int, body: bytes, ctype: str = "application/json", extra_headers: dict[str, str] | None = None) -> None:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for k, v in (extra_headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                path = self.path.split("?", 1)[0]
                if path == "/":
                    # Root is edge-blocked by Akamai, while API paths are reachable
                    self._send(
                        403,
                        b"Access Denied Reference #18.deadbeef",
                        ctype="text/html",
                        extra_headers={"Server": "AkamaiGHost"},
                    )
                    return
                if path == "/api/v1/health":
                    self._send(200, json.dumps({"ok": True}).encode("utf-8"))
                    return
                if path == "/redir-internal":
                    self._send(302, b"", extra_headers={"Location": "/api/v1/health"})
                    return
                if path == "/redir-external":
                    self._send(302, b"", extra_headers={"Location": "https://evil.thirdparty.example/steal"})
                    return
                if path.startswith("/api/v1/vouchers/"):
                    vid = path.rsplit("/", 1)[-1]
                    with srv.lock:
                        rec = srv.vouchers.get(vid)
                    if rec is None:
                        self._send(404, json.dumps({"error": "not_found"}).encode("utf-8"))
                        return
                    self._send(200, json.dumps(rec).encode("utf-8"))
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

                if path == "/api/v1/vouchers/create":
                    with srv.lock:
                        srv.seq += 1
                        vid = f"vch-{srv.seq}"
                        rec = {"voucher_id": vid, "redeemed": False, "owner": "user_b"}
                        srv.vouchers[vid] = rec
                    self._send(200, json.dumps(rec).encode("utf-8"))
                    return

                if path == "/api/v1/vouchers/redeem":
                    vid = str(data.get("voucher_id") or "")
                    with srv.lock:
                        rec = srv.vouchers.get(vid)
                        if rec is None:
                            self._send(404, json.dumps({"error": "not_found"}).encode("utf-8"))
                            return
                        if rec["redeemed"]:
                            self._send(409, json.dumps({"error": "already_redeemed"}).encode("utf-8"))
                            return
                        rec["redeemed"] = True
                        snap = dict(rec)
                    self._send(200, json.dumps({"redeemed": True, "voucher": snap}).encode("utf-8"))
                    return

                self._send(404, json.dumps({"error": "not_found"}).encode("utf-8"))

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.origin = f"http://127.0.0.1:{int(self.httpd.server_address[1])}"
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_OneTimeAndRedirectServer":
        self._thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class TestExploreAndBugFixes(unittest.TestCase):
    def setUp(self) -> None:
        self._old_a = os.environ.get("BB_AUTH_A")
        self._old_b = os.environ.get("BB_AUTH_B")
        os.environ["BB_AUTH_A"] = TOKEN_A
        os.environ["BB_AUTH_B"] = TOKEN_B

    def tearDown(self) -> None:
        for k, old in (("BB_AUTH_A", self._old_a), ("BB_AUTH_B", self._old_b)):
            if old is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = old

    def test_one_time_state_transition_auto_replay_and_redirects_and_preflight(self) -> None:
        with _OneTimeAndRedirectServer() as srv, tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ep = paths.EngagementPaths(root, "onetime-lab")
            st = store.EngagementStore(ep)
            pol = scope.ScopePolicy(
                project="onetime-lab",
                in_scope_origins=[srv.origin],
                allow_private_lab=True,
                allow_in_scope_redirects=True,
                min_interval_ms=0,
                accounts={"account_a": {"headers_env": {"Authorization": "BB_AUTH_A"}}},
            )

            # 1) Root-only Akamai 403 must recover when API probe_paths are provided
            pf = preflight.run_preflight(pol, output_path=ep.preflight_file, probe_paths=["/api/v1/health"])
            self.assertEqual(pf["verdict"], preflight.STATUS_READY)
            self.assertEqual(pf["origins"][0]["state"], "REACHABLE")

            # 2) In-scope redirects allowed, cross-origin redirects strictly blocked
            gc = guard.GuardedClient(pol, audit_log=ep.audit_log_file)
            r_in = gc.request("GET", f"{srv.origin}/redir-internal", unit_id="redir-test")
            self.assertEqual(r_in.status, 200)
            self.assertTrue(r_in.url.endswith("/api/v1/health"))
            with self.assertRaises(guard.ScopeBlockedError):
                gc.request("GET", f"{srv.origin}/redir-external", unit_id="redir-test")

            # 3) One-time voucher redeem returns 409 on 2nd hit -> auto fresh_setup replay proves VERIFIED_FINDING!
            h = st.add_hypothesis({
                "title": "Cross-tenant one-time voucher redeem mutation",
                "track": "workflow_state_integrity",
                "endpoint": f"{srv.origin}/api/v1/vouchers/redeem",
                "method": "POST",
                "verification_spec": {
                    "kind": "tenant_write_readback",
                    "setup": [{
                        "name": "mint_voucher",
                        "method": "POST",
                        "url": f"{srv.origin}/api/v1/vouchers/create",
                        "account": "account_a",
                        "extract": {"voucher_id": "/voucher_id"},
                    }],
                    "probe": {
                        "method": "POST",
                        "url": f"{srv.origin}/api/v1/vouchers/redeem",
                        "account": "account_a",
                        "json_body": {"voucher_id": "{{voucher_id}}"},
                    },
                    "readback": {
                        "method": "GET",
                        "url": srv.origin + "/api/v1/vouchers/{{voucher_id}}",
                        "account": "account_a",
                    },
                    "rules": {
                        "probe_assertions": [{"kind": "status_in", "values": [200]}],
                        "readback_assertions": [
                            {"kind": "status_in", "values": [200]},
                            {"kind": "json_pointer_equals", "pointer": "/redeemed", "expected": True},
                        ],
                        "replay_mode": "auto",
                        "require_replay": True,
                    },
                },
            })
            res = verifier.verify_hypothesis(st, pol, h["id"])
            self.assertEqual(res["verdict"], store.STATUS_VERIFIED)
            self.assertTrue(res["oracle_result"]["replay_consistent"])
            self.assertTrue(res["oracle_result"]["readback_confirmed"])

    def test_thread_safe_barrier_concurrency_and_new_oracle_invariants(self) -> None:
        with LocalLabServer() as srv, tempfile.TemporaryDirectory() as td:
            ep = paths.EngagementPaths(Path(td), "race-lab")
            st = store.EngagementStore(ep)
            pol = scope.ScopePolicy(
                project="race-lab",
                in_scope_origins=[srv.origin],
                allow_private_lab=True,
                max_race_concurrency=6,
                min_interval_ms=50,
                accounts={"account_a": {"headers_env": {"Authorization": "BB_AUTH_A"}}},
            )
            h = st.add_hypothesis({
                "title": "Burnpoints 6-thread synchronized race condition",
                "track": "workflow_state_integrity",
                "endpoint": f"{srv.origin}/api/v2/loyalty/burnpoints",
                "method": "POST",
                "verification_spec": {
                    "kind": "tenant_write_readback",
                    "probe": {
                        "method": "POST",
                        "url": f"{srv.origin}/api/v2/loyalty/burnpoints",
                        "account": "account_a",
                        "json_body": {"discount": 100},
                        "concurrency": 6,
                    },
                    "readback": {
                        "method": "GET",
                        "url": f"{srv.origin}/api/v2/loyalty/basket",
                        "account": "account_a",
                    },
                    "rules": {
                        "probe_assertions": [
                            {"kind": "concurrency_ok_count_gte", "value": 6},
                        ],
                        "readback_assertions": [
                            {"kind": "json_pointer_gte", "pointer": "/burns", "value": 6},
                            {"kind": "invariant_compare", "left": "readback:/total_discount", "op": ">", "right": 100},
                        ],
                        "require_replay": False,
                    },
                },
            })
            res = verifier.verify_hypothesis(st, pol, h["id"])
            self.assertEqual(res["verdict"], store.STATUS_VERIFIED)
            audit_lines = [ln for ln in ep.audit_log_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertGreaterEqual(len(audit_lines), 7)

    def test_apk_jadx_vendor_skip_har_form_and_impact_cvss_gate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1) APK with generic non-retail endpoints (/rest/tickets/{id}, /kyc/verify) + static png ignored
            apk = root / "vibe.apk"
            manifest = (
                '<?xml version="1.0" encoding="utf-8"?>'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
                'package="com.vibe.app" android:versionName="1.0" android:versionCode="1">'
                '<application><activity android:name=".MainActivity" /></application></manifest>'
            )
            dex_blob = (
                b"dex\n035\x00Lcom/vibe/app/ApiClient;\x00"
                b"/rest/tickets/{ticketId}\x00"
                b"/bookings/{id}/confirm\x00"
                b"/assets/logo.png\x00"
            )
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", manifest.encode("utf-8"))
                zf.writestr("classes.dex", dex_blob)

            idx = apk_index.index_apk_target(apk, root / "idx", run_jadx=False)
            self.assertIn("/rest/tickets/{ticketId}", idx["api_paths"])
            self.assertIn("/bookings/{id}/confirm", idx["api_paths"])
            self.assertNotIn("/assets/logo.png", idx["api_paths"])

            # 2) _scan_jadx_routes must skip >1500 androidx vendor files and find app package @HTTP route
            jadx_src = root / "jadx_src" / "sources"
            vendor_dir = jadx_src / "androidx" / "core"
            vendor_dir.mkdir(parents=True)
            for i in range(1550):
                (vendor_dir / f"V{i}.java").write_text("class V {}", encoding="utf-8")
            app_dir = jadx_src / "com" / "vibe" / "app"
            app_dir.mkdir(parents=True)
            (app_dir / "KycService.java").write_text(
                'interface KycService { @HTTP(method = "PATCH", path = "/kyc/{id}") Object upd(); }',
                encoding="utf-8",
            )
            routes = seam_extract._scan_jadx_routes(jadx_src, package_name="com.vibe.app")
            self.assertTrue(any(r["method"] == "PATCH" and r["path"] == "/kyc/{id}" for r in routes))

            # 3) HAR form-urlencoded + traffic 401->200 upgrade
            pol = scope.ScopePolicy(project="har-fix", in_scope_origins=["https://api.vibe.test"])
            har = root / "app.har"
            har.write_text(json.dumps({
                "log": {
                    "entries": [
                        {
                            "request": {
                                "method": "POST",
                                "url": "https://api.vibe.test/rest/tickets/12",
                                "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
                                "postData": {"mimeType": "application/x-www-form-urlencoded", "text": "ticket_id=12&amount=50"},
                            },
                            "response": {"status": 401, "headers": [], "content": {"text": '{"error":"unauth"}'}},
                        },
                        {
                            "request": {
                                "method": "POST",
                                "url": "https://api.vibe.test/rest/tickets/12",
                                "headers": [{"name": "Content-Type", "value": "application/x-www-form-urlencoded"}],
                                "postData": {"mimeType": "application/x-www-form-urlencoded", "text": "ticket_id=12&amount=50"},
                            },
                            "response": {"status": 200, "headers": [], "content": {"text": '{"ok":true,"ticket_id":"12"}'}},
                        },
                    ]
                }
            }), encoding="utf-8")
            c_res = contracts.build_contracts_from_har(har, root / "contracts.json", scope_policy=pol)
            c0 = c_res["contracts"][0]
            self.assertEqual(c0["request_form_keys"], ["amount", "ticket_id"])
            self.assertIn("/form/ticket_id", c0["request_id_pointers"])
            t_res = traffic.import_har(har, root / "traffic", scope_policy=pol)
            self.assertEqual(t_res["in_scope_endpoints"][0]["status"], 200)

            # 4) Impact/CVSS Gate: blocks low-CVSS noise, preserves critical /login auth bypass
            low_imp = dedup.assess_impact_and_cvss({
                "title": "Missing security header X-Frame-Options",
                "track": "generic_manifest_checklist",
                "endpoint": "/v2/public",
            })
            self.assertTrue(low_imp["suppress_low_value"])
            self.assertLess(low_imp["cvss_score"], 4.0)

            crit_imp = dedup.assess_impact_and_cvss({
                "title": "Authentication bypass via forged token claim on /login",
                "track": "backend_auth_trust",
                "endpoint": "/login",
                "verification_spec": {"kind": "token_trust_diff"},
            })
            self.assertFalse(crit_imp["suppress_low_value"])
            self.assertGreaterEqual(crit_imp["cvss_score"], 8.0)

    def test_two_phase_explore_then_prove_end_to_end_cli(self) -> None:
        with LocalLabServer() as srv, tempfile.TemporaryDirectory() as td:
            root = Path(td)
            old_env = {k: os.environ.get(k) for k in ("BBV13_ROOT", "BBV13_HOME")}
            os.environ["BBV13_ROOT"] = str(root / "ws")
            os.environ["BBV13_HOME"] = str(root / "home")
            try:
                rc0, _, err0 = _run_cli([
                    "internal", "scope", "--project", "exp-lab",
                    "init", "--origin", srv.origin, "--allow-private-lab", "--json",
                ])
                self.assertEqual(rc0, 0, err0)
                ep = paths.EngagementPaths(root / "ws", "exp-lab")

                # Provide realistic HAR recording so Explorer discovers multi-step, trust-diff, and race surfaces
                har_path = root / "capture.har"
                har_path.write_text(json.dumps({
                    "log": {
                        "entries": [
                            {
                                "request": {"method": "POST", "url": f"{srv.origin}/api/v2/orders/create", "headers": []},
                                "response": {"status": 200, "headers": [], "content": {"text": '{"order_id":"ord-dyn-1","expected_amount":500}'}},
                            },
                            {
                                "request": {
                                    "method": "POST",
                                    "url": f"{srv.origin}/api/v2/payments/initiate",
                                    "headers": [],
                                    "postData": {"text": '{"order_id":"ord-dyn-1","amount":500}'},
                                },
                                "response": {"status": 200, "headers": [], "content": {"text": '{"initiated":true}'}},
                            },
                            {
                                "request": {"method": "GET", "url": f"{srv.origin}/api/v2/orders/ord-dyn-1", "headers": []},
                                "response": {"status": 200, "headers": [], "content": {"text": '{"order_id":"ord-dyn-1","paid_amount":500}'}},
                            },
                            {
                                "request": {
                                    "method": "POST",
                                    "url": f"{srv.origin}/api/v2/oauth/mobile-exchange",
                                    "headers": [],
                                    "postData": {"text": '{"claimed_role":"standard"}'},
                                },
                                "response": {"status": 200, "headers": [], "content": {"text": '{"scope":"user:read","elevated":false}'}},
                            },
                            {
                                "request": {
                                    "method": "POST",
                                    "url": f"{srv.origin}/api/v2/loyalty/burnpoints",
                                    "headers": [],
                                    "postData": {"text": '{"discount":100}'},
                                },
                                "response": {"status": 200, "headers": [], "content": {"text": '{"applied":true}'}},
                            },
                        ]
                    }
                }), encoding="utf-8")

                rc1, _, err1 = _run_cli(["internal", "contracts", "--project", "exp-lab", "--har", str(har_path), "--json"])
                self.assertEqual(rc1, 0, err1)

                # Run full autonomous Two-Phase Explore -> Prove -> Report via headless CLI!
                rc2, out2, err2 = _run_cli([
                    "android", "--headless", "--workspace", str(root / "ws"),
                    "--project", "exp-lab", "--explore", "--max-steps", "15",
                ])
                self.assertEqual(rc2, 0, err2)
                payload = json.loads(out2)
                self.assertGreaterEqual(len(payload["explore"]["promoted_hypotheses"]), 3)
                self.assertGreaterEqual(payload["orchestrator"]["verified"], 3)
                ready = [r for r in payload["reports"] if r["readiness"] == "READY"]
                self.assertGreaterEqual(len(ready), 3)
                self.assertTrue(Path(ready[0]["path"]).is_file())
            finally:
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v

    def test_reactive_llm_explore_rejects_low_cvss_and_promotes_high_impact(self) -> None:
        with LocalLabServer() as srv, tempfile.TemporaryDirectory() as td:
            ep = paths.EngagementPaths(Path(td), "llm-exp")
            st = store.EngagementStore(ep)
            pol = scope.ScopePolicy(
                project="llm-exp",
                in_scope_origins=[srv.origin],
                allow_private_lab=True,
                min_interval_ms=0,
                accounts={"account_a": {"headers_env": {"Authorization": "BB_AUTH_A"}}},
            )
            st.add_hypothesis({
                "title": "Explore candidate invoice",
                "endpoint": f"{srv.origin}/api/v2/tenants/tenant-b/invoices/inv-200",
                "method": "GET",
                "priority": 80.0,
            })

            # Simulate an interactive LLM exploring:
            # Turn 1: sends bad template {{missing_var}} (must NOT crash, must feed back error!)
            # Turn 2: sends valid probe -> sees owner=user_b
            # Turn 3: tries to promote a low-CVSS missing header finding -> SUPPRESSED!
            # Turn 4: pivots & promotes real cross-tenant PII/canary exposure -> PROMOTED!
            scripted_turns = [
                llm.LLMRun(
                    role="explorer",
                    model="gw/test",
                    text="",
                    items=[{
                        "action": "send_probe",
                        "method": "GET",
                        "url": f"{srv.origin}/api/v2/tenants/tenant-b/invoices/{{{{missing_var}}}}",
                        "account": "account_a",
                    }],
                ),
                llm.LLMRun(
                    role="explorer",
                    model="gw/test",
                    text="",
                    items=[{
                        "action": "send_probe",
                        "method": "GET",
                        "url": f"{srv.origin}/api/v2/tenants/tenant-b/invoices/inv-200",
                        "account": "account_a",
                    }],
                ),
                llm.LLMRun(
                    role="explorer",
                    model="gw/test",
                    text="",
                    items=[{
                        "action": "promote_poc",
                        "title": "Missing Security Header X-Frame-Options",
                        "track": "generic_manifest_checklist",
                        "verification_spec": {
                            "kind": "differential",
                            "probe": {"method": "GET", "url": f"{srv.origin}/api/v2/tenants/tenant-b/invoices/inv-200", "account": "account_a"},
                            "rules": {"probe_assertions": [{"kind": "status_in", "values": [200]}]},
                        },
                    }],
                ),
                llm.LLMRun(
                    role="explorer",
                    model="gw/test",
                    text="",
                    items=[{
                        "action": "promote_poc",
                        "title": "Cross-tenant invoice exposure",
                        "track": "cross_tenant_api",
                        "priority": 95,
                        "rationale": "Account A membaca canary invoice user_b",
                        "verification_spec": {
                            "kind": "tenant_read",
                            "probe": {"method": "GET", "url": f"{srv.origin}/api/v2/tenants/tenant-b/invoices/inv-200", "account": "account_a"},
                            "rules": {
                                "probe_assertions": [
                                    {"kind": "status_in", "values": [200]},
                                    {"kind": "json_pointer_equals", "pointer": "/owner", "expected": "user_b"},
                                ],
                                "require_replay": True,
                            },
                        },
                    }],
                ),
            ]
            cfg = cfg_mod.V13Config(roles={r: "gw/test" for r in cfg_mod.ROLES})
            with patch.object(llm.OMPClient, "ask_json", side_effect=scripted_turns):
                targets = explorer.gather_explore_targets(st, pol)
                client = guard.GuardedClient(pol, audit_log=ep.audit_log_file)
                res = explorer._llm_explore_surface(
                    st, pol, client, llm.OMPClient(ep.cache_dir), "gw/test", targets[0], max_turns=4
                )
            self.assertEqual(len(res["suppressed"]), 1)
            self.assertEqual(len(res["promoted"]), 1)
            self.assertTrue(any(t.get("action") == "send_probe_error" for t in res["trace"]))

    def test_sample_path_query_redaction_and_arbitrary_owner_cross_tenant(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pol = scope.ScopePolicy(project="samp", in_scope_origins=["https://api.vibe.test"])
            har = root / "q.har"
            har.write_text(json.dumps({
                "log": {
                    "entries": [{
                        "request": {"method": "GET", "url": "https://api.vibe.test/api/v1/orders/999?token=supersecret99&tab=info", "headers": []},
                        "response": {"status": 200, "headers": [], "content": {"text": '{"order_id":999}'}},
                    }]
                }
            }), encoding="utf-8")
            c_res = contracts.build_contracts_from_har(har, root / "contracts.json", scope_policy=pol)
            c0 = c_res["contracts"][0]
            self.assertEqual(c0["path_template"], "/api/v1/orders/{id}")
            self.assertIn("/api/v1/orders/999", c0["sample_path"])
            self.assertNotIn("supersecret99", c0["sample_path"])

    def test_generous_1m_context_retries_and_dynamic_model_picker(self) -> None:
        from bbv13 import discovery, launcher

        with LocalLabServer() as srv, tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 1) Generous 1M-context body keeps full details up to 32KB without clipping normal payloads
            medium = {"items": [{"id": i, "blob": "x" * 200} for i in range(20)]}
            compact = explorer._compact_body_for_llm(medium)
            self.assertEqual(len(compact["items"]), 20)

            # 2) OMPClient retries cleanly on transient errors up to `retries` and succeeds when gateway recovers
            fake_omp = root / "fake-omp.exe"
            fake_omp.write_text("", encoding="utf-8")
            with patch.dict(os.environ, {"OMP_BIN": str(fake_omp)}):
                client = llm.OMPClient(root / "cache", retries=3, max_calls=None)
                side_fx = [
                    ("[OMP_ERROR] transient blip", {}, 0.1, 0, ""),
                    ('{"action": "stop", "reason": "ok"}', {}, 0.2, 0, ""),
                ]
                with patch.object(client, "_run_once", side_effect=side_fx) as m_run:
                    res = client.ask_json("explorer", "jono-gateway/deepseek-n", "sys", "usr", use_cache=False)
                self.assertEqual(m_run.call_count, 2)
                self.assertEqual(res.items[0]["action"], "stop")
                self.assertFalse(res.fatal_gateway_error)

            # 3) run_explore_loop lets AI explore ALL in-scope surfaces (even 404s that might accept POST/PATCH), while strictly blocking out-of-scope
            ep = paths.EngagementPaths(root / "ws", "dyn-lab")
            st = store.EngagementStore(ep)
            os.environ["BB_AUTH_A"] = "Bearer lab-token-account-a"
            try:
                pol = scope.ScopePolicy(
                    project="dyn-lab",
                    in_scope_origins=[srv.origin],
                    allow_private_lab=True,
                    min_interval_ms=0,
                    accounts={"account_a": {"headers_env": {"Authorization": "BB_AUTH_A"}}},
                )
                st.add_hypothesis({"title": "In-scope 404 on GET", "endpoint": f"{srv.origin}/api/v2/does-not-exist", "method": "GET", "priority": 90})
                st.add_hypothesis({"title": "Out-of-scope 3P", "endpoint": "https://evil.thirdparty.example/api", "method": "GET", "priority": 95})

                cfg = cfg_mod.V13Config(roles={r: "jono-gateway/deepseek-n" for r in cfg_mod.ROLES})
                with patch.dict(os.environ, {"OMP_BIN": str(fake_omp)}):
                    with patch.object(
                        llm.OMPClient,
                        "_run_once",
                        return_value=('{"action": "stop", "reason": "clean"}', {}, 0.1, 0, ""),
                    ) as m_live:
                        exp_res = explorer.run_explore_loop(st, pol, cfg, use_llm=True)
                # Out-of-scope skipped, in-scope 404 allowed for autonomous AI exploration
                self.assertEqual(m_live.call_count, 1)
                self.assertEqual(exp_res["llm_calls_made"], 1)
            finally:
                os.environ.pop("BB_AUTH_A", None)

            # 4) Dynamic interactive role picker (Orchestrator, Hunter, Verifier, Judge, Collector) + hunter/judge overlay
            models = [
                discovery.Model("jono-gateway", "jono-gateway/deepseek-n", "DeepSeek N", 1048576, 8192, True, ("text",)),
                discovery.Model("jono-gateway", "jono-gateway/ergo-1.0-n", "Ergo 1.0", 1048576, 8192, True, ("text",)),
                discovery.Model("jono-gateway", "jono-gateway/harbor/mimo-v2.6-flash:free", "Mimo TH", 1048576, 8192, True, ("text",)),
            ]
            old_home = os.environ.get("BBV13_HOME")
            os.environ["BBV13_HOME"] = str(root / "home")
            try:
                # Choose by index 1 (deepseek-n), query "ergo", Enter (keep), index 3 (mimo), Enter (keep)
                answers = iter(["1", "ergo", "", "3", ""])
                picked = launcher.interactive_role_picker(
                    cfg_mod.V13Config(roles={r: "jono-gateway/deepseek-n" for r in cfg_mod.ROLES}),
                    models=models,
                    input_fn=lambda _p: next(answers),
                    output_fn=lambda _m: None,
                )
                self.assertEqual(picked.roles["orchestrator"], "jono-gateway/deepseek-n")
                self.assertEqual(picked.roles["analyst"], "jono-gateway/ergo-1.0-n")
                self.assertEqual(picked.roles["skeptic"], "jono-gateway/harbor/mimo-v2.6-flash:free")
                overlay = picked.to_omp_overlay()
                self.assertEqual(overlay["modelRoles"]["hunter"], "jono-gateway/ergo-1.0-n")
                self.assertEqual(overlay["modelRoles"]["judge"], "jono-gateway/harbor/mimo-v2.6-flash:free")
            finally:
                if old_home is None:
                    os.environ.pop("BBV13_HOME", None)
                else:
                    os.environ["BBV13_HOME"] = old_home

            # 5) GuardedClient converts http.client.HTTPException into OSError instead of crashing
            import http.client
            gc = guard.GuardedClient(pol)
            with patch.object(gc._opener, "open", side_effect=http.client.RemoteDisconnected("closed")):
                with self.assertRaises(OSError):
                    gc.request("GET", f"{srv.origin}/", unit_id="drop-test")


if __name__ == "__main__":
    unittest.main()
