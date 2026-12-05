"""Unit and E2E tests for all BB V13.2 Lean upgrades."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
import zipfile
from io import StringIO
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bbv13 import apk_index, cli, config as cfg_mod, contracts, dedup, paths, preflight, scope, store, verifier
from lab_v13.server import TOKEN_A, TOKEN_B, LocalLabServer


def _run_cli(args: list[str]) -> tuple[int, str, str]:
    out, err = StringIO(), StringIO()
    with patch.object(sys, "stdout", out), patch.object(sys, "stderr", err):
        rc = cli.main(args)
    return rc, out.getvalue(), err.getvalue()


class TestV132Upgrades(unittest.TestCase):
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

    def test_flutter_libapp_auto_extraction_and_jadx_partial_rc1(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            apk = root / "flutter_app.apk"
            manifest = (
                '<?xml version="1.0" encoding="utf-8"?>'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
                'package="com.lab.flutterapp" android:versionName="3.1.0" android:versionCode="310">'
                '<application><activity android:name=".MainActivity" android:exported="true" /></application>'
                "</manifest>"
            )
            libapp_blob = (
                b"\x7fELF\x00"
                b"https://api.loyalty.example/v2/scanandgo/burnpoints\x00"
                b"/v2/loyalty/points/transfer\x00"
                b"x-demo-account\x00firebaseio.com\x00"
            )
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", manifest.encode("utf-8"))
                zf.writestr("classes.dex", b"dex\n035\x00Lcom/lab/flutterapp/MainActivity;\x00")
                zf.writestr("lib/arm64-v8a/libapp.so", libapp_blob)

            out_dir = root / "indexed"
            idx = apk_index.index_apk_target(apk, out_dir, run_jadx=False)
            self.assertEqual(idx["framework"], "flutter")
            self.assertIn("https://api.loyalty.example/v2/scanandgo/burnpoints", idx["urls"])
            self.assertIn("/v2/loyalty/points/transfer", idx["api_paths"])
            self.assertTrue((out_dir / "native" / "libapp_strings.txt").is_file())
            self.assertTrue((out_dir / "native" / "libapp_paths.txt").is_file())

            # Simulate jadx exiting rc=1 while still producing Java sources
            jadx_sources = out_dir / "jadx_src" / "sources" / "com" / "lab"
            jadx_sources.mkdir(parents=True)
            (jadx_sources / "Api.java").write_text("class Api {}", encoding="utf-8")
            jdir, jcount, _jrc = apk_index._optional_jadx_decompile(apk, out_dir)
            self.assertIsNotNone(jdir)
            self.assertEqual(jcount, 1)

    def test_multi_step_setup_extract_template_and_fail_fast(self) -> None:
        with LocalLabServer() as srv, tempfile.TemporaryDirectory() as td:
            ep = paths.EngagementPaths(Path(td), "chain-lab")
            st = store.EngagementStore(ep)
            pol = scope.ScopePolicy(
                project="chain-lab",
                in_scope_origins=[srv.origin],
                allow_private_lab=True,
                min_interval_ms=0,
                accounts={"account_a": {"headers_env": {"Authorization": "BB_AUTH_A"}}},
            )

            # 1) Multi-step: createOrder -> extract order_id -> initiate with amount=10 -> readback
            h = st.add_hypothesis({
                "title": "Multi-step createOrder to payment initiate amount tamper",
                "track": "workflow_state_integrity",
                "endpoint": f"{srv.origin}/api/v2/payments/initiate",
                "method": "POST",
                "verification_spec": {
                    "kind": "tenant_write_readback",
                    "setup": [
                        {
                            "name": "create_order",
                            "method": "POST",
                            "url": f"{srv.origin}/api/v2/orders/create",
                            "account": "account_a",
                            "extract": {"order_id": "/order_id"},
                        }
                    ],
                    "probe": {
                        "method": "POST",
                        "url": f"{srv.origin}/api/v2/payments/initiate",
                        "account": "account_a",
                        "json_body": {"order_id": "{{order_id}}", "amount": 10},
                    },
                    "readback": {
                        "method": "GET",
                        "url": srv.origin + "/api/v2/orders/{{order_id}}",
                        "account": "account_a",
                    },
                    "rules": {
                        "probe_assertions": [
                            {"kind": "status_in", "values": [200]},
                            {"kind": "json_pointer_equals", "pointer": "/initiated", "expected": True},
                        ],
                        "readback_assertions": [
                            {"kind": "status_in", "values": [200]},
                            {"kind": "json_pointer_equals", "pointer": "/order_id", "expected": "{{order_id}}"},
                            {"kind": "json_pointer_equals", "pointer": "/paid_amount", "expected": 10},
                            {"kind": "json_pointer_equals", "pointer": "/expected_amount", "expected": 500},
                        ],
                        "require_replay": True,
                    },
                },
            })
            res = verifier.verify_hypothesis(st, pol, h["id"])
            self.assertEqual(res["verdict"], store.STATUS_VERIFIED)
            self.assertTrue(res["oracle_result"]["readback_confirmed"])

            # 2) Unresolved placeholder must fail fast before network request
            h_bad = st.add_hypothesis({
                "title": "Unresolved template guard",
                "endpoint": srv.origin + "/api/v2/orders/{{MISSING_VAR}}",
                "verification_spec": {
                    "kind": "differential",
                    "probe": {"method": "GET", "url": srv.origin + "/api/v2/orders/{{MISSING_VAR}}", "account": "account_a"},
                    "rules": {"probe_assertions": [{"kind": "status_in", "values": [200]}]},
                },
            })
            res_bad = verifier.verify_hypothesis(st, pol, h_bad["id"])
            self.assertEqual(res_bad["verdict"], store.STATUS_INCONCLUSIVE)
            self.assertIn("belum terisi", res_bad.get("error", ""))

    def test_controlled_idempotency_concurrency_and_hard_cap(self) -> None:
        with LocalLabServer() as srv, tempfile.TemporaryDirectory() as td:
            ep = paths.EngagementPaths(Path(td), "idem-lab")
            st = store.EngagementStore(ep)
            pol = scope.ScopePolicy(
                project="idem-lab",
                in_scope_origins=[srv.origin],
                allow_private_lab=True,
                min_interval_ms=0,
                accounts={"account_a": {"headers_env": {"Authorization": "BB_AUTH_A"}}},
            )

            # Controlled 2-request parallel burnpoints + authoritative readback
            h = st.add_hypothesis({
                "title": "Loyalty burnpoints double discount via 2 parallel requests",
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
                        "concurrency": 2,
                    },
                    "readback": {
                        "method": "GET",
                        "url": f"{srv.origin}/api/v2/loyalty/basket",
                        "account": "account_a",
                    },
                    "rules": {
                        "probe_assertions": [
                            {"kind": "status_in", "values": [200]},
                            {"kind": "json_pointer_equals", "pointer": "/_concurrency/ok_2xx_count", "expected": 2},
                        ],
                        "readback_assertions": [
                            {"kind": "status_in", "values": [200]},
                            {"kind": "json_pointer_equals", "pointer": "/burns", "expected": 2},
                            {"kind": "json_pointer_equals", "pointer": "/total_discount", "expected": 200},
                        ],
                        "require_replay": False,
                    },
                },
            })
            res = verifier.verify_hypothesis(st, pol, h["id"])
            self.assertEqual(res["verdict"], store.STATUS_VERIFIED)

            # Hard cap must reject concurrency > 3
            h_cap = st.add_hypothesis({
                "title": "Excessive concurrency blocked",
                "endpoint": f"{srv.origin}/api/v2/loyalty/burnpoints",
                "verification_spec": {
                    "kind": "differential",
                    "probe": {
                        "method": "POST",
                        "url": f"{srv.origin}/api/v2/loyalty/burnpoints",
                        "account": "account_a",
                        "concurrency": 5,
                    },
                    "rules": {"probe_assertions": [{"kind": "status_in", "values": [200]}]},
                },
            })
            res_cap = verifier.verify_hypothesis(st, pol, h_cap["id"])
            self.assertEqual(res_cap["verdict"], store.STATUS_INCONCLUSIVE)
            self.assertIn("2..3", res_cap.get("error", ""))

    def test_preflight_contracts_nonflat_dedup_and_skeptic_gate(self) -> None:
        with LocalLabServer() as ok_srv, LocalLabServer(simulate_akamai_block=True) as blocked_srv, tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1) Preflight detects Akamai edge block vs reachable origin
            pol_blocked = scope.ScopePolicy(project="geo", in_scope_origins=[blocked_srv.origin], allow_private_lab=True)
            pf_blocked = preflight.run_preflight(pol_blocked, output_path=root / "pf_b.json")
            self.assertEqual(pf_blocked["verdict"], preflight.STATUS_EDGE_BLOCKED)

            pol_ok = scope.ScopePolicy(
                project="open",
                in_scope_origins=[ok_srv.origin],
                allow_private_lab=True,
                accounts={"account_a": {"headers_env": {"Authorization": "BB_AUTH_A"}}},
            )
            pf_ok = preflight.run_preflight(pol_ok, output_path=root / "pf_ok.json")
            self.assertEqual(pf_ok["verdict"], preflight.STATUS_READY)

            # 2) HAR Contracts builder extracts schema, ID pointers, chronological flow, and redacts tokens
            har_path = root / "flow.har"
            har_path.write_text(json.dumps({
                "log": {
                    "entries": [
                        {
                            "request": {
                                "method": "POST",
                                "url": f"{ok_srv.origin}/api/v2/orders/create",
                                "headers": [
                                    {"name": "Authorization", "value": "Bearer super-secret-har-token"},
                                    {"name": "X-Store-Id", "value": "UAE-01"},
                                ],
                                "postData": {"text": '{"basketId": "b-1", "amount": 500}'},
                            },
                            "response": {
                                "status": 200,
                                "headers": [],
                                "content": {"text": '{"order_id": "ord-99", "status": "PENDING"}'},
                            },
                        },
                        {
                            "request": {
                                "method": "GET",
                                "url": "https://analytics.vendor.example/ping",
                                "headers": [],
                            },
                            "response": {"status": 204, "headers": [], "content": {"text": ""}},
                        },
                    ]
                }
            }), encoding="utf-8")
            c_res = contracts.build_contracts_from_har(har_path, root / "contracts.json", scope_policy=pol_ok)
            self.assertEqual(c_res["in_scope_contracts"], 1)
            self.assertEqual(c_res["skipped_out_of_scope"], 1)
            c0 = c_res["contracts"][0]
            self.assertEqual(c0["non_sensitive_headers"].get("X-Store-Id"), "UAE-01")
            self.assertIn("/order_id", c0["response_id_pointers"])
            self.assertIn("/basketId", c0["request_id_pointers"])
            self.assertNotIn("super-secret-har-token", (root / "contracts.json").read_text(encoding="utf-8"))

            # 3) Non-flat dedup + known_issues VRT matching (Share Rewards style)
            known_file = root / "known_issues.json"
            known_file.write_text(json.dumps([
                {"vrt_category": "Failure to Invalidate Session", "keywords": ["logout", "invalidate session"]},
                {"vrt_category": "Disclosure of Secrets", "keywords": ["hardcoded secret", "embedded key"]},
            ]), encoding="utf-8")
            r_known = dedup.estimate_duplicate_risk(
                {"title": "Token still valid after logout (Failure to Invalidate Session)", "endpoint": "/api/v1/logout", "track": "backend_auth_trust"},
                known_issues_path=known_file,
            )
            r_novel = dedup.estimate_duplicate_risk(
                {
                    "title": "Scan & Go burnpoints multi-step desync",
                    "endpoint": "/v2/scanandgo/burnpoints",
                    "track": "workflow_state_integrity",
                    "verification_spec": {"setup": [{"method": "POST"}], "probe": {"concurrency": 2}},
                },
                known_issues_path=known_file,
            )
            self.assertEqual(r_known["risk_level"], "HIGH")
            self.assertEqual(r_novel["risk_level"], "LOW")

            # 4) Enforced independent skeptic CLI rejects skeptic == verifier
            old_home = os.environ.get("BBV13_HOME")
            old_root = os.environ.get("BBV13_ROOT")
            os.environ["BBV13_HOME"] = str(root / "home")
            os.environ["BBV13_ROOT"] = str(root / "ws")
            try:
                bad_cfg = cfg_mod.V13Config(
                    default_project="sk-test",
                    roles={r: "gw/same-model" for r in cfg_mod.ROLES},
                )
                cfg_mod.save_config(bad_cfg)
                ep_sk = paths.EngagementPaths(root / "ws", "sk-test")
                st_sk = store.EngagementStore(ep_sk)
                h_sk = st_sk.add_hypothesis({"title": "Skeptic gate test"})
                rc_fail, _, err_fail = _run_cli(["internal", "skeptic", "--project", "sk-test", "--hypothesis", h_sk["id"]])
                self.assertNotEqual(rc_fail, 0)
                self.assertIn("INDEPENDENCE GATE VIOLATION", err_fail)
            finally:
                for k, old in (("BBV13_HOME", old_home), ("BBV13_ROOT", old_root)):
                    if old is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = old


if __name__ == "__main__":
    unittest.main()
