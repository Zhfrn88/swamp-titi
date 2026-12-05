"""Unit tests for BB V13 Phase 0, Phase 1, and Phase 2 core invariants."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path

from bbv13 import config as cfg_mod
from bbv13 import discovery, guard, launcher, llm, oracle, paths, redact, scope, store


class TestLLMParserV10Fixes(unittest.TestCase):
    """Verify V10's fatal Client._collect() bug is permanently eliminated."""

    def test_collect_pretty_printed_operator_and_intake_json(self) -> None:
        raw = """
        Ringkasan analis:
        ```json
        {
          "operator": {
            "action": "verify_endpoint",
            "endpoint": "/api/v1/orders/42"
          },
          "observer": {
            "status": "normal"
          }
        }
        ```
        Dan blok kedua:
        {
          "intake": {
            "origins": ["https://api.example.com"],
            "packages": ["com.example.app"]
          }
        }
        """
        items = llm.collect_json_items(raw)
        self.assertEqual(len(items), 2)
        self.assertIn("operator", items[0])
        self.assertIn("observer", items[0])
        self.assertIn("intake", items[1])

    def test_collect_fenced_array_and_multiline_nested(self) -> None:
        raw = '```json\n[{"id": "H-001", "track": "cross_tenant_api"}, {"id": "H-002", "track": "backend_auth_trust"}]\n```'
        items = llm.collect_json_items(raw)
        self.assertEqual([i["id"] for i in items], ["H-001", "H-002"])


class TestConfigAndLauncher(unittest.TestCase):
    def setUp(self) -> None:
        self.models = [
            discovery.Model(provider="gw1", selector="gw1/model-alpha", name="Alpha", context=200000, max_out=8192, tools_hint=True, input=("text",)),
            discovery.Model(provider="gw2", selector="gw2/model-beta", name="Beta", context=128000, max_out=8192, tools_hint=True, input=("text",)),
            discovery.Model(provider="gw2", selector="gw2/model-fast-free", name="Fast Free", context=64000, max_out=4096, tools_hint=True, input=("text",)),
        ]

    def test_default_config_enforces_independent_skeptic(self) -> None:
        cfg = cfg_mod.build_default_from_catalog(self.models, preset="balanced")
        self.assertNotEqual(cfg.roles["verifier"], cfg.roles["skeptic"])
        # Distinct gateways preferred when >=2 gateways exist
        self.assertNotEqual(
            cfg.roles["verifier"].split("/", 1)[0],
            cfg.roles["skeptic"].split("/", 1)[0],
        )
        self.assertEqual(cfg.validate(), [])

    def test_config_persistence_and_omp_overlay_sync(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_path = root / "config.json"
            cfg = cfg_mod.build_default_from_catalog(self.models, preset="balanced")
            cfg.default_project = "demo-app"
            cfg_mod.save_config(cfg, cfg_path)
            loaded = cfg_mod.load_config(cfg_path)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.default_project, "demo-app")
            self.assertEqual(loaded.roles, cfg.roles)

            fake_omp = root / "fake-omp"
            fake_omp.write_text("#!/bin/sh\n", encoding="utf-8")
            old_omp_bin = os.environ.get("OMP_BIN")
            os.environ["OMP_BIN"] = str(fake_omp)
            try:
                cmd, env, overlay = launcher.build_omp_command(
                    workspace=root,
                    cfg=loaded,
                    project="demo-app",
                    resume=False,
                    max_time="45m",
                )
            finally:
                if old_omp_bin is None:
                    os.environ.pop("OMP_BIN", None)
                else:
                    os.environ["OMP_BIN"] = old_omp_bin
            self.assertEqual(cmd[0], str(fake_omp))
            self.assertTrue(overlay.is_file())
            overlay_data = json.loads(overlay.read_text(encoding="utf-8"))
            self.assertEqual(overlay_data["modelRoles"]["skeptic"], loaded.roles["skeptic"])
            self.assertIn("--extension", cmd)
            self.assertIn("--session-dir", cmd)
            self.assertIn("--max-time", cmd)
            self.assertEqual(env["BBV13_PROJECT"], "demo-app")


class TestScopeFirewallAndGuard(unittest.TestCase):
    def test_third_party_firewall_and_private_ip_block(self) -> None:
        pol = scope.ScopePolicy(
            project="demo",
            in_scope_origins=["https://api.target.example"],
            allow_private_lab=False,
        )
        pol.record_third_party("https://analytics.vendor.example/v1/events")

        cat_ok, _ = pol.classify_url("https://api.target.example/v1/profile")
        self.assertEqual(cat_ok, scope.IN_SCOPE_TARGET)

        cat_3p, _ = pol.classify_url("https://analytics.vendor.example/v1/events")
        self.assertEqual(cat_3p, scope.THIRD_PARTY_OBSERVED)

        cat_priv, _ = pol.classify_url("http://127.0.0.1:8080/internal")
        self.assertEqual(cat_priv, scope.DENIED)

        cat_meta, _ = pol.classify_url("http://169.254.169.254/latest/meta-data/")
        self.assertEqual(cat_meta, scope.DENIED)

        # GuardedClient must refuse both 3P and private IP before any socket I/O
        client = guard.GuardedClient(pol)
        with self.assertRaises(guard.ScopeBlockedError) as cm3p:
            client.request("GET", "https://analytics.vendor.example/v1/events", unit_id="H-001")
        self.assertEqual(cm3p.exception.category, scope.THIRD_PARTY_OBSERVED)

        with self.assertRaises(guard.ScopeBlockedError) as cmpriv:
            client.request("GET", "http://127.0.0.1:8080/internal", unit_id="H-001")
        self.assertEqual(cmpriv.exception.category, scope.DENIED)

        # Explicit human authorization unlocks an origin
        pol.authorize_origin("https://analytics.vendor.example")
        cat_after, _ = pol.classify_url("https://analytics.vendor.example/v1/events")
        self.assertEqual(cat_after, scope.IN_SCOPE_TARGET)


class TestRedactionAndStoreResume(unittest.TestCase):
    def test_redaction_strips_bearer_jwt_and_env_secret(self) -> None:
        os.environ["BBV13_TEST_TOKEN"] = "Bearer super-secret-token-value-12345"
        try:
            headers, secrets = redact.resolve_headers_env({"Authorization": "BBV13_TEST_TOKEN"})
            self.assertIn("Authorization", headers)
            clean_h = redact.redact_headers(headers, extra_secrets=secrets)
            self.assertEqual(clean_h["Authorization"], "[REDACTED]")
            clean_txt = redact.redact_text(
                "leaked token super-secret-token-value-12345 and eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sigvalue123",
                extra_secrets=secrets,
            )
            self.assertNotIn("super-secret-token-value-12345", clean_txt)
            self.assertIn("[JWT-REDACTED]", clean_txt)
        finally:
            os.environ.pop("BBV13_TEST_TOKEN", None)

    def test_store_crash_resume_and_sha256_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            ep = paths.EngagementPaths(Path(td), "resume-lab")
            st = store.EngagementStore(ep)
            h1 = st.add_hypothesis({"title": "Cross-tenant read", "status": store.STATUS_IN_PROGRESS})
            h2 = st.add_hypothesis({"title": "Already verified", "status": store.STATUS_VERIFIED})

            ev = st.save_evidence(
                h1["id"],
                "probe",
                {"headers": {"Authorization": "Bearer raw-should-redact"}, "body": {"ok": True}},
                extra_secrets=["raw-should-redact"],
            )
            self.assertEqual(len(ev["sha256"]), 64)
            saved_text = Path(ev["path"]).read_text(encoding="utf-8")
            self.assertNotIn("raw-should-redact", saved_text)

            recovered = st.recover_in_progress()
            self.assertEqual(recovered, [h1["id"]])
            self.assertEqual(st.load_hypothesis(h1["id"])["status"], store.STATUS_PENDING)
            self.assertEqual(st.load_hypothesis(h2["id"])["status"], store.STATUS_VERIFIED)


class TestSemanticOracle(unittest.TestCase):
    def test_distinguishes_verified_normal_and_flaky_hypothesis(self) -> None:
        rules = {
            "probe_assertions": [
                {"kind": "status_in", "values": [200]},
                {"kind": "json_pointer_equals", "pointer": "/owner", "expected": "user_b"},
            ],
            "normal_assertions": [
                {"kind": "status_in", "values": [403, 404]},
            ],
            "require_replay": True,
        }

        # Verified: probe + replay match victim owner
        ok_resp = {"status": 200, "json_body": {"owner": "user_b", "secret_note": "canary-b"}, "body_text": ""}
        res_ok = oracle.evaluate_verification("tenant_read", {"probe": ok_resp, "replay": ok_resp}, rules)
        self.assertEqual(res_ok["verdict"], store.STATUS_VERIFIED)
        self.assertTrue(res_ok["passed"])

        # Normal: server enforces 403
        deny_resp = {"status": 403, "json_body": {"error": "forbidden"}, "body_text": ""}
        res_norm = oracle.evaluate_verification("tenant_read", {"probe": deny_resp, "replay": deny_resp}, rules)
        self.assertEqual(res_norm["verdict"], store.STATUS_NORMAL)

        # Flaky replay: probe succeeds once, replay fails -> HYPOTHESIS (blocked from READY)
        res_flaky = oracle.evaluate_verification("tenant_read", {"probe": ok_resp, "replay": deny_resp}, rules)
        self.assertEqual(res_flaky["verdict"], store.STATUS_HYPOTHESIS)
        blks = oracle.blockers({"oracle_result": res_flaky, "evidence_refs": [], "skeptic_review": None})
        self.assertGreaterEqual(len(blks), 3)

    def test_write_requires_authoritative_readback(self) -> None:
        rules = {
            "probe_assertions": [{"kind": "status_in", "values": [200]}],
            "readback_assertions": [{"kind": "json_pointer_equals", "pointer": "/title", "expected": "canary-updated"}],
            "require_replay": True,
        }
        write_ok = {"status": 200, "json_body": {"updated": True}, "body_text": ""}
        rb_unchanged = {"status": 200, "json_body": {"title": "original"}, "body_text": ""}
        rb_changed = {"status": 200, "json_body": {"title": "canary-updated"}, "body_text": ""}

        res_no_change = oracle.evaluate_verification(
            "tenant_write_readback",
            {"probe": write_ok, "replay": write_ok, "readback": rb_unchanged},
            rules,
        )
        self.assertEqual(res_no_change["verdict"], store.STATUS_HYPOTHESIS)
        self.assertFalse(res_no_change["readback_confirmed"])

        res_changed = oracle.evaluate_verification(
            "tenant_write_readback",
            {"probe": write_ok, "replay": write_ok, "readback": rb_changed},
            rules,
        )
        self.assertEqual(res_changed["verdict"], store.STATUS_VERIFIED)
        self.assertTrue(res_changed["readback_confirmed"])


if __name__ == "__main__":
    unittest.main()
