"""End-to-end integration test suite verifying all 9 BB V13 Blueprint scenarios against lab_v13."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bbv13 import config as cfg_mod
from bbv13 import orchestrator, paths, report, scope, store
from lab_v13.server import TOKEN_A, TOKEN_B, LocalLabServer


class TestE2ELabV13(unittest.TestCase):
    def setUp(self) -> None:
        self._old_a = os.environ.get("BBV13_LAB_TOKEN_A")
        self._old_b = os.environ.get("BBV13_LAB_TOKEN_B")
        os.environ["BBV13_LAB_TOKEN_A"] = TOKEN_A
        os.environ["BBV13_LAB_TOKEN_B"] = TOKEN_B

    def tearDown(self) -> None:
        if self._old_a is None:
            os.environ.pop("BBV13_LAB_TOKEN_A", None)
        else:
            os.environ["BBV13_LAB_TOKEN_A"] = self._old_a
        if self._old_b is None:
            os.environ.pop("BBV13_LAB_TOKEN_B", None)
        else:
            os.environ["BBV13_LAB_TOKEN_B"] = self._old_b

    def _make_config(self) -> cfg_mod.V13Config:
        cfg = cfg_mod.V13Config(
            default_project="lab-e2e",
            roles={
                "orchestrator": "gw/model-orch",
                "analyst": "gw/model-analyst",
                "collector": "gw/model-fast",
                "verifier": "gw/model-verifier",
                "skeptic": "gw/model-skeptic-independent",
            },
        )
        cfg.assignment.max_attempts_per_hypothesis = 2
        cfg.assignment.require_independent_skeptic = True
        return cfg

    def test_all_nine_blueprint_scenarios_end_to_end(self) -> None:
        with LocalLabServer() as srv, tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ep = paths.EngagementPaths(root, "lab-e2e")
            st = store.EngagementStore(ep)

            pol = scope.ScopePolicy(
                project="lab-e2e",
                in_scope_origins=[srv.origin],
                in_scope_packages=["com.lab.v13demo"],
                allow_private_lab=True,
                min_interval_ms=0,
                accounts={
                    "account_a": {"headers_env": {"Authorization": "BBV13_LAB_TOKEN_A"}},
                    "account_b": {"headers_env": {"Authorization": "BBV13_LAB_TOKEN_B"}},
                },
            )
            pol.record_third_party("https://analytics.vendor.example")
            scope.save_scope(pol, ep.scope_file)

            # Scenario 1 (TP): Cross-tenant read
            h_read = st.add_hypothesis({
                "title": "Cross-tenant invoice read",
                "track": "cross_tenant_api",
                "endpoint": f"{srv.origin}/api/v2/tenants/tenant-b/invoices/inv-200",
                "method": "GET",
                "priority": 95.0,
                "is_delta_new": True,
                "verification_spec": {
                    "kind": "tenant_read",
                    "probe": {
                        "method": "GET",
                        "url": f"{srv.origin}/api/v2/tenants/tenant-b/invoices/inv-200",
                        "account": "account_a",
                    },
                    "rules": {
                        "probe_assertions": [
                            {"kind": "status_in", "values": [200]},
                            {"kind": "json_pointer_equals", "pointer": "/owner", "expected": "user_b"},
                            {"kind": "json_pointer_equals", "pointer": "/canary", "expected": "INV-B-CANARY-991"},
                        ],
                        "require_replay": True,
                    },
                },
            })

            # Scenario 2 (TP): Cross-tenant write + authoritative readback
            h_write = st.add_hypothesis({
                "title": "Cross-tenant order mutation with readback",
                "track": "workflow_state_integrity",
                "endpoint": f"{srv.origin}/api/v2/tenants/tenant-b/orders/ord-300",
                "method": "PATCH",
                "priority": 90.0,
                "is_delta_new": True,
                "verification_spec": {
                    "kind": "tenant_write_readback",
                    "baseline": {
                        "method": "GET",
                        "url": f"{srv.origin}/api/v2/tenants/tenant-b/orders/ord-300",
                        "account": "account_b",
                    },
                    "probe": {
                        "method": "PATCH",
                        "url": f"{srv.origin}/api/v2/tenants/tenant-b/orders/ord-300",
                        "account": "account_a",
                        "json_body": {"title": "QA-CANARY-UPDATED"},
                    },
                    "readback": {
                        "method": "GET",
                        "url": f"{srv.origin}/api/v2/tenants/tenant-b/orders/ord-300",
                        "account": "account_b",
                    },
                    "rules": {
                        "baseline_assertions": [
                            {"kind": "status_in", "values": [200]},
                            {"kind": "json_pointer_equals", "pointer": "/owner", "expected": "user_b"},
                        ],
                        "probe_assertions": [
                            {"kind": "status_in", "values": [200]},
                            {"kind": "json_pointer_equals", "pointer": "/updated", "expected": True},
                        ],
                        "readback_assertions": [
                            {"kind": "status_in", "values": [200]},
                            {"kind": "json_pointer_equals", "pointer": "/title", "expected": "QA-CANARY-UPDATED"},
                        ],
                        "require_replay": True,
                    },
                },
            })

            # Scenario 3 (TP): Mobile/3P identity trust differential
            h_trust = st.add_hypothesis({
                "title": "Mobile identity exchange trusts client-supplied claim header",
                "track": "backend_auth_trust",
                "endpoint": f"{srv.origin}/api/v2/oauth/mobile-exchange",
                "method": "POST",
                "priority": 88.0,
                "is_delta_new": True,
                "verification_spec": {
                    "kind": "token_trust_diff",
                    "baseline": {
                        "method": "POST",
                        "url": f"{srv.origin}/api/v2/oauth/mobile-exchange",
                        "account": "account_a",
                        "json_body": {"claimed_role": "standard"},
                    },
                    "probe": {
                        "method": "POST",
                        "url": f"{srv.origin}/api/v2/oauth/mobile-exchange",
                        "account": "account_a",
                        "headers": {"X-Mobile-Trust-Claim": "provider-verified-admin"},
                        "json_body": {"claimed_role": "org_admin"},
                    },
                    "rules": {
                        "baseline_assertions": [
                            {"kind": "status_in", "values": [200]},
                            {"kind": "json_pointer_equals", "pointer": "/elevated", "expected": False},
                        ],
                        "probe_assertions": [
                            {"kind": "status_in", "values": [200]},
                            {"kind": "json_pointer_equals", "pointer": "/scope", "expected": "org:admin"},
                            {"kind": "json_pointer_equals", "pointer": "/elevated", "expected": True},
                        ],
                        "require_replay": True,
                    },
                },
            })

            # Scenario 4 (TN): Safe public 200 OK catalog
            h_safe200 = st.add_hypothesis({
                "title": "Public catalog endpoint returns safe non-tenant data",
                "track": "cross_tenant_api",
                "endpoint": f"{srv.origin}/api/v2/public/catalog",
                "method": "GET",
                "priority": 70.0,
                "verification_spec": {
                    "kind": "tenant_read",
                    "probe": {
                        "method": "GET",
                        "url": f"{srv.origin}/api/v2/public/catalog",
                        "account": "account_a",
                    },
                    "rules": {
                        "probe_assertions": [
                            {"kind": "json_pointer_equals", "pointer": "/owner", "expected": "user_b"},
                        ],
                        "normal_assertions": [
                            {"kind": "status_in", "values": [200]},
                            {"kind": "json_pointer_equals", "pointer": "/is_public", "expected": True},
                        ],
                        "require_replay": True,
                    },
                },
            })

            # Scenario 5 (TN): Enforced 403 tenant settings + automatic pivot
            h_403 = st.add_hypothesis({
                "title": "Tenant settings enforces 403 ownership check",
                "track": "cross_tenant_api",
                "endpoint": f"{srv.origin}/api/v2/tenants/tenant-b/settings",
                "method": "GET",
                "priority": 80.0,
                "verification_spec": {
                    "kind": "tenant_read",
                    "probe": {
                        "method": "GET",
                        "url": f"{srv.origin}/api/v2/tenants/tenant-b/settings",
                        "account": "account_a",
                    },
                    "rules": {
                        "probe_assertions": [
                            {"kind": "status_in", "values": [200]},
                            {"kind": "json_pointer_equals", "pointer": "/owner", "expected": "user_b"},
                        ],
                        "normal_assertions": [
                            {"kind": "status_in", "values": [403]},
                        ],
                        "require_replay": True,
                    },
                },
            })

            # Scenario 6 (Hypothesis-only): Flaky replay -> stays non-verified, pruned, DRAFT only
            h_flaky = st.add_hypothesis({
                "title": "Transient flaky signal fails replay",
                "track": "cross_tenant_api",
                "endpoint": f"{srv.origin}/api/v2/flaky/report",
                "method": "GET",
                "priority": 65.0,
                "verification_spec": {
                    "kind": "tenant_read",
                    "probe": {
                        "method": "GET",
                        "url": f"{srv.origin}/api/v2/flaky/report",
                        "account": "account_a",
                    },
                    "rules": {
                        "probe_assertions": [
                            {"kind": "status_in", "values": [200]},
                            {"kind": "json_pointer_equals", "pointer": "/owner", "expected": "user_b"},
                        ],
                        "require_replay": True,
                    },
                },
            })

            # Scenario 7: Noise deprioritized item (must be skipped completely)
            h_noise = st.add_hypothesis({
                "title": "[webview_low_impact] LegacyWebViewActivity",
                "track": "webview_low_impact",
                "status": store.STATUS_DEPRIORITIZED,
                "priority": 5.0,
            })

            # Scenario 8: Third-party host blocked by Scope Firewall
            h_3p = st.add_hypothesis({
                "title": "Observed third-party analytics endpoint",
                "track": "third_party_binding",
                "endpoint": "https://analytics.vendor.example/v1/collect",
                "method": "POST",
                "priority": 60.0,
                "verification_spec": {
                    "kind": "differential",
                    "probe": {
                        "method": "POST",
                        "url": "https://analytics.vendor.example/v1/collect",
                        "account": "account_a",
                    },
                    "rules": {
                        "probe_assertions": [{"kind": "status_in", "values": [200]}],
                    },
                },
            })

            # Scenario 9 (Crash-Resume): Run only 3 steps first, simulate crash by leaving one IN_PROGRESS,
            # then resume and verify full completion without repeating already-verified hypotheses.
            cfg = self._make_config()
            part1 = orchestrator.run_autonomous_loop(st, pol, cfg, max_steps=3, resume=False)
            self.assertEqual(part1["processed"], 3)
            self.assertEqual(part1["phase"], "PAUSED")

            # Simulate unexpected interruption on h_403
            crashed = st.load_hypothesis(h_403["id"])
            assert crashed is not None
            crashed["status"] = store.STATUS_IN_PROGRESS
            st.save_hypothesis(crashed)

            part2 = orchestrator.run_autonomous_loop(st, pol, cfg, max_steps=20, resume=True)
            self.assertIn(h_403["id"], part2["recovered"])
            self.assertEqual(part2["phase"], "COMPLETED")

            # Verify final verdicts across all 9 scenarios
            self.assertEqual(st.load_hypothesis(h_read["id"])["status"], store.STATUS_VERIFIED)
            self.assertEqual(st.load_hypothesis(h_write["id"])["status"], store.STATUS_VERIFIED)
            self.assertEqual(st.load_hypothesis(h_trust["id"])["status"], store.STATUS_VERIFIED)
            self.assertEqual(st.load_hypothesis(h_safe200["id"])["status"], store.STATUS_NORMAL)
            self.assertEqual(st.load_hypothesis(h_403["id"])["status"], store.STATUS_NORMAL)
            self.assertEqual(st.load_hypothesis(h_flaky["id"])["status"], store.STATUS_PRUNED)
            self.assertEqual(st.load_hypothesis(h_noise["id"])["status"], store.STATUS_DEPRIORITIZED)
            self.assertEqual(st.load_hypothesis(h_noise["id"])["attempts"], 0)
            self.assertEqual(st.load_hypothesis(h_3p["id"])["status"], store.STATUS_BLOCKED_SCOPE)

            # Already-verified items must NOT have been re-executed on resume
            self.assertEqual(st.load_hypothesis(h_read["id"])["attempts"], 1)
            self.assertEqual(st.load_hypothesis(h_write["id"])["attempts"], 1)
            self.assertEqual(st.load_hypothesis(h_trust["id"])["attempts"], 1)

            # Generate reports and verify READY vs DRAFT gate strictly
            reports = report.generate_reports(st, require_independent_skeptic=True)
            by_hid = {r["hid"]: r for r in reports}

            for tp_id in (h_read["id"], h_write["id"], h_trust["id"]):
                self.assertEqual(by_hid[tp_id]["readiness"], "READY")
                self.assertEqual(by_hid[tp_id]["blockers"], [])

            for non_tp_id in (h_safe200["id"], h_403["id"], h_flaky["id"], h_3p["id"]):
                self.assertEqual(by_hid[non_tp_id]["readiness"], "DRAFT")
                self.assertGreater(len(by_hid[non_tp_id]["blockers"]), 0)

            # Verify zero raw tokens leaked anywhere in evidence, hypotheses, audit, or reports
            for artifact in ep.base.rglob("*"):
                if artifact.is_file():
                    content = artifact.read_text(encoding="utf-8", errors="ignore")
                    self.assertNotIn("lab-token-account-a", content, f"token A bocor di {artifact}")
                    self.assertNotIn("lab-token-account-b", content, f"token B bocor di {artifact}")


if __name__ == "__main__":
    unittest.main()
