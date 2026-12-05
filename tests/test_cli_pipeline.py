"""End-to-end CLI pipeline tests for BB V13 Android (auto-delta, seed, pause, headless)."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from io import StringIO
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bbv13 import cli, paths, scope, store
from lab_v13.make_test_apks import build_lab_apk
from lab_v13.server import TOKEN_A, TOKEN_B, LocalLabServer


def _run_cli(args: list[str]) -> tuple[int, str, str]:
    out, err = StringIO(), StringIO()
    with patch.object(sys, "stdout", out), patch.object(sys, "stderr", err):
        rc = cli.main(args)
    return rc, out.getvalue(), err.getvalue()


class TestCLIPipelineE2E(unittest.TestCase):
    def test_scope_init_auto_delta_seed_pause_and_headless(self) -> None:
        with LocalLabServer() as srv, tempfile.TemporaryDirectory() as td:
            root = Path(td)
            old_env = {
                k: os.environ.get(k)
                for k in ("BBV13_ROOT", "BBV13_HOME", "BB_AUTH_A", "BB_AUTH_B")
            }
            os.environ["BBV13_ROOT"] = str(root / "ws")
            os.environ["BBV13_HOME"] = str(root / "home")
            os.environ["BB_AUTH_A"] = TOKEN_A
            os.environ["BB_AUTH_B"] = TOKEN_B

            try:
                # 1. Init scope + accounts.env.template
                rc, out, err = _run_cli([
                    "internal", "scope", "--project", "cli-lab",
                    "init", "--origin", srv.origin, "--package", "com.lab.v13demo",
                    "--allow-private-lab", "--json",
                ])
                self.assertEqual(rc, 0, err)
                ep = paths.EngagementPaths(root / "ws", "cli-lab")
                self.assertTrue(ep.scope_file.is_file())
                self.assertTrue(ep.accounts_template.is_file())
                self.assertIn("BB_AUTH_A", ep.accounts_template.read_text(encoding="utf-8"))

                # 2. Index v1.apk then v2.apk -> must auto-archive v1 to previous/ and emit delta.json
                v1 = build_lab_apk(root / "apks" / "v1.apk", origin=srv.origin, version_name="1.0.0", version_code="100", include_v2_features=False)
                v2 = build_lab_apk(root / "apks" / "v2.apk", origin=srv.origin, version_name="2.0.0", version_code="200", include_v2_features=True)

                rc1, _, err1 = _run_cli(["internal", "index", "--project", "cli-lab", "--apk", str(v1), "--no-jadx", "--json"])
                self.assertEqual(rc1, 0, err1)
                self.assertFalse(ep.apk_delta_file.is_file())

                rc2, out2, err2 = _run_cli(["internal", "index", "--project", "cli-lab", "--apk", str(v2), "--no-jadx", "--json"])
                self.assertEqual(rc2, 0, err2)
                idx_payload = json.loads(out2)
                self.assertIsNotNone(idx_payload["auto_delta"])
                self.assertTrue(ep.apk_delta_file.is_file())
                self.assertTrue((ep.apk_previous_dir / "index.json").is_file())
                self.assertIn(f"{srv.origin}/api/v2/oauth/mobile-exchange", idx_payload["auto_delta"]["added_urls"])

                # 3. Extract seams & seed store queue
                rc3, out3, err3 = _run_cli(["internal", "seams", "--project", "cli-lab", "--seed", "--json"])
                self.assertEqual(rc3, 0, err3)
                seams_payload = json.loads(out3)
                self.assertGreater(len(seams_payload["seeded_ids"]), 0)
                pol = scope.load_scope(ep.scope_file)
                assert pol is not None
                self.assertIn("https://analytics.vendor.example", pol.third_party_observed)
                self.assertNotIn("https://analytics.vendor.example", pol.in_scope_origins)

                # Attach one verification_spec to the newly seeded invoice hypothesis & run headless
                st = store.EngagementStore(ep)
                invoice_h = next(
                    h for h in st.list_hypotheses()
                    if h.get("endpoint", "").endswith("/api/v2/tenants/tenant-b/invoices/inv-200")
                )
                invoice_h["verification_spec"] = {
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
                        ],
                        "require_replay": True,
                    },
                }
                st.save_hypothesis(invoice_h)

                # 4. Pause checkpoint
                rc4, out4, err4 = _run_cli(["internal", "pause", "--project", "cli-lab", "--note", "jeda uji", "--json"])
                self.assertEqual(rc4, 0, err4)
                self.assertEqual(json.loads(out4)["phase"], "PAUSED")

                # 5. Headless resume runs verification & produces READY report
                rc5, out5, err5 = _run_cli([
                    "android", "--headless", "--workspace", str(root / "ws"),
                    "--project", "cli-lab", "--resume", "--max-steps", "10",
                ])
                self.assertEqual(rc5, 0, err5)
                headless_payload = json.loads(out5)
                self.assertEqual(headless_payload["orchestrator"]["verified"], 1)
                ready_reports = [r for r in headless_payload["reports"] if r["readiness"] == "READY"]
                self.assertEqual(len(ready_reports), 1)
                self.assertEqual(ready_reports[0]["hid"], invoice_h["id"])
            finally:
                for k, v in old_env.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v


if __name__ == "__main__":
    unittest.main()
