"""Unit tests for BB V13 Phase 3 & Phase 4 (APK index, delta, seams, dedup, device, HAR)."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

from bbv13 import apk_delta, apk_index, dedup, device, scope, seam_extract, store, traffic


def _make_fixture_apk(
    apk_path: Path,
    *,
    package: str,
    version_name: str,
    version_code: str,
    dex_strings: list[str],
    extra_activities: list[str] | None = None,
    uses_cleartext: bool = False,
) -> Path:
    activities_xml = "\n".join(
        f'    <activity android:name="{act}" android:exported="true" />'
        for act in (extra_activities or [])
    )
    cleartext = 'android:usesCleartextTraffic="true"' if uses_cleartext else ""
    manifest = f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="{package}"
    android:versionName="{version_name}"
    android:versionCode="{version_code}">
  <uses-permission android:name="android.permission.INTERNET" />
  <application {cleartext}>
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <data android:scheme="demoapp" android:host="open" android:pathPrefix="/orders" />
      </intent-filter>
    </activity>
{activities_xml}
  </application>
</manifest>
"""
    dex_blob = b"dex\n035\x00" + b"\x00".join(s.encode("ascii") for s in dex_strings) + b"\x00"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest.encode("utf-8"))
        zf.writestr("classes.dex", dex_blob)
    return apk_path


class TestAPKIndexDeltaAndSeams(unittest.TestCase):
    def test_real_binaryeye_axml_and_dex_index(self) -> None:
        raw_path = os.environ.get("BBV13_BINARYEYE_APK", "").strip()
        sample = Path(raw_path) if raw_path else None
        if sample is None or not sample.is_file():
            self.skipTest("optional BBV13_BINARYEYE_APK fixture not provided")
        with tempfile.TemporaryDirectory() as td:
            idx = apk_index.index_apk_target(sample, Path(td), run_jadx=False)
            self.assertEqual(idx["package"], "de.markusfisch.android.binaryeye")
            self.assertGreater(len(idx["components"]), 0)
            self.assertGreater(len(idx["classes"]), 20)

    def test_split_apk_delta_seams_noise_deprioritization_and_dedup(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            v1_apk = _make_fixture_apk(
                root / "v1.apk",
                package="com.lab.finapp",
                version_name="1.0.0",
                version_code="100",
                dex_strings=[
                    "Lcom/lab/finapp/ApiClient;",
                    "https://api.lab.example/v1/profile",
                    "https://analytics.vendor.example/v1/track",
                ],
                extra_activities=[".LegacyWebViewActivity"],
                uses_cleartext=True,
            )
            # v2 as a split APK folder (base.apk + split_feature.apk)
            v2_dir = root / "v2_splits"
            v2_dir.mkdir()
            _make_fixture_apk(
                v2_dir / "base.apk",
                package="com.lab.finapp",
                version_name="2.0.0",
                version_code="200",
                dex_strings=[
                    "Lcom/lab/finapp/ApiClient;",
                    "https://api.lab.example/v1/profile",
                    "https://api.lab.example/v2/tenants/{id}/invoices",
                    "https://analytics.vendor.example/v1/track",
                ],
                extra_activities=[".LegacyWebViewActivity"],
                uses_cleartext=True,
            )
            with zipfile.ZipFile(v2_dir / "split_auth.apk", "w") as zf:
                zf.writestr(
                    "classes.dex",
                    b"dex\n035\x00Lcom/lab/finapp/MobileTrustExchange;\x00"
                    b"https://api.lab.example/v2/oauth/mobile-exchange\x00"
                    b"firebaseio.com\x00x-device-id\x00",
                )

            old_idx = apk_index.index_apk_target(v1_apk, root / "out_v1", run_jadx=False)
            new_idx = apk_index.index_apk_target(v2_dir, root / "out_v2", run_jadx=False)
            delta = apk_delta.compute_delta(old_idx, new_idx, root / "delta.json")

            self.assertEqual(len(new_idx["apk_files"]), 2)
            self.assertIn("https://api.lab.example/v2/oauth/mobile-exchange", delta["added_urls"])
            self.assertIn("https://api.lab.example/v2/tenants/{id}/invoices", delta["added_urls"])
            self.assertIn("firebase", delta["added_sdks"])
            self.assertTrue(delta["has_backend_delta"])

            pol = scope.ScopePolicy(
                project="finapp",
                in_scope_origins=["https://api.lab.example"],
                in_scope_packages=["com.lab.finapp"],
            )
            seams = seam_extract.extract_seams(new_idx, root / "out_v2", scope_policy=pol, delta=delta)

            # Third-party host observed but never in-scope
            self.assertIn("https://analytics.vendor.example", seams["third_party_hosts"])
            self.assertNotIn("https://analytics.vendor.example", pol.in_scope_origins)

            # New delta backend auth/tenant endpoints must outrank generic profile & noise
            top_endpoints = [h["endpoint"] for h in seams["prioritized_hypotheses"][:2]]
            self.assertIn("https://api.lab.example/v2/oauth/mobile-exchange", top_endpoints)
            self.assertIn("https://api.lab.example/v2/tenants/{id}/invoices", top_endpoints)

            # WebView & cleartext checklist items must be deprioritized
            dep_tracks = {d["track"] for d in seams["deprioritized"]}
            self.assertIn("webview_low_impact", dep_tracks)
            self.assertIn("generic_manifest_checklist", dep_tracks)
            for item in seams["deprioritized"]:
                self.assertEqual(item["status"], store.STATUS_DEPRIORITIZED)

            # Dedup risk: delta backend seam is LOW, generic checklist is HIGH
            risk_new = dedup.estimate_duplicate_risk(seams["prioritized_hypotheses"][0], delta=delta)
            risk_noise = dedup.estimate_duplicate_risk(seams["deprioritized"][0], delta=delta)
            self.assertEqual(risk_new["risk_level"], "LOW")
            self.assertEqual(risk_noise["risk_level"], "HIGH")
            self.assertIn("bukan jaminan", risk_new["disclaimer"].lower())


class TestDeviceAndTraffic(unittest.TestCase):
    def test_primitive_and_typed_intent_extras_fix_v10_bug(self) -> None:
        flags = device.normalize_intent_extras({
            "url": "https://api.lab.example/callback",
            "retries": 2,
            "silent": True,
            "ts": {"type": "long", "value": 1700000000},
        })
        self.assertEqual(
            flags,
            [
                "--es", "url", "https://api.lab.example/callback",
                "--ei", "retries", "2",
                "--ez", "silent", "true",
                "--el", "ts", "1700000000",
            ],
        )

    def test_har_import_redacts_secrets_and_classifies_third_party(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            har_file = root / "sample.har"
            har_payload = {
                "log": {
                    "entries": [
                        {
                            "request": {
                                "method": "GET",
                                "url": "https://api.lab.example/v2/orders/99",
                                "headers": [
                                    {"name": "Authorization", "value": "Bearer live-secret-token-xyz"},
                                    {"name": "X-Client-Version", "value": "2.0.0"},
                                ],
                            },
                            "response": {
                                "status": 200,
                                "headers": [{"name": "Set-Cookie", "value": "sid=supersecretcookie"}],
                                "content": {"text": '{"order_id": 99, "owner": "user_b"}'},
                            },
                        },
                        {
                            "request": {
                                "method": "POST",
                                "url": "https://metrics.thirdparty.example/collect",
                                "headers": [{"name": "X-Api-Key", "value": "tp-key-123456"}],
                            },
                            "response": {"status": 204, "headers": [], "content": {"text": ""}},
                        },
                    ]
                }
            }
            har_file.write_text(json.dumps(har_payload), encoding="utf-8")
            pol = scope.ScopePolicy(project="lab", in_scope_origins=["https://api.lab.example"])
            res = traffic.import_har(har_file, root / "traffic", scope_policy=pol)

            self.assertEqual(res["in_scope_count"], 1)
            self.assertEqual(res["third_party_count"], 1)
            self.assertIn("https://metrics.thirdparty.example", pol.third_party_observed)
            saved_raw = (root / "traffic" / "endpoints_live.json").read_text(encoding="utf-8")
            self.assertNotIn("live-secret-token-xyz", saved_raw)
            self.assertNotIn("supersecretcookie", saved_raw)
            self.assertNotIn("tp-key-123456", saved_raw)


if __name__ == "__main__":
    unittest.main()
