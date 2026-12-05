"""Deterministic v1/v2 test APK generator for BB V13 Android local QA lab."""
from __future__ import annotations

import zipfile
from pathlib import Path


def build_lab_apk(
    dest: Path,
    *,
    origin: str,
    version_name: str,
    version_code: str,
    include_v2_features: bool = False,
) -> Path:
    """Create a deterministic APK archive with manifest + DEX strings for local QA testing."""
    dest = Path(dest).resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)
    origin = origin.rstrip("/")

    manifest = f"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.lab.v13demo"
    android:versionName="{version_name}"
    android:versionCode="{version_code}">
  <uses-permission android:name="android.permission.INTERNET" />
  <application android:usesCleartextTraffic="true">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter>
        <data android:scheme="v13lab" android:host="open" android:pathPrefix="/invoices" />
      </intent-filter>
    </activity>
    <activity android:name=".HelpWebViewActivity" android:exported="true" />
  </application>
</manifest>
"""
    strings = [
        "Lcom/lab/v13demo/ApiService;",
        f"{origin}/api/v2/public/catalog",
        f"{origin}/api/v2/tenants/tenant-b/settings",
        "https://analytics.vendor.example/v1/collect",
    ]
    if include_v2_features:
        strings += [
            "Lcom/lab/v13demo/MobileAuthExchange;",
            f"{origin}/api/v2/tenants/tenant-b/invoices/inv-200",
            f"{origin}/api/v2/tenants/tenant-b/orders/ord-300",
            f"{origin}/api/v2/oauth/mobile-exchange",
            "firebaseio.com",
            "x-mobile-trust-claim",
        ]

    dex_blob = b"dex\n035\x00" + b"\x00".join(s.encode("ascii") for s in strings) + b"\x00"
    with zipfile.ZipFile(dest, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest.encode("utf-8"))
        zf.writestr("classes.dex", dex_blob)
    return dest
