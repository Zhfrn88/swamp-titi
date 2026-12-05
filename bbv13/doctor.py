"""Honest cross-platform health check for BB V13 Android.

Unlike V10's doctor.py (which never checked Android tooling), V13 checks every
required and optional dependency, Android SDK locations, AVDs, and attached devices,
and clearly separates READY capabilities from missing prerequisites.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

from . import discovery


def find_sdk_binary(name: str) -> str | None:
    """Locate Android SDK or analysis binaries across PATH and common SDK install roots."""
    direct = shutil.which(name) or shutil.which(f"{name}.bat") or shutil.which(f"{name}.exe")
    if direct:
        return direct

    env_roots = [os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")]
    candidates = [Path(r) for r in env_roots if r and Path(r).is_dir()]
    candidates += [
        p for p in (
            Path.home() / "dev" / "android-sdk",
            Path.home() / "AppData" / "Local" / "Android" / "Sdk",
            Path("C:/Android/Sdk"),
            Path("/opt/android-sdk"),
            Path("/usr/lib/android-sdk"),
            Path("/root/android-sdk"),
        )
        if p.is_dir() and p not in candidates
    ]

    patterns = {
        "adb": ["platform-tools/adb.exe", "platform-tools/adb"],
        "aapt2": ["build-tools/*/aapt2.exe", "build-tools/*/aapt2"],
        "apkanalyzer": ["cmdline-tools/*/bin/apkanalyzer.bat", "cmdline-tools/*/bin/apkanalyzer"],
        "emulator": ["emulator/emulator.exe", "emulator/emulator"],
    }
    for root in candidates:
        for pat in patterns.get(name, []):
            hits = sorted(root.glob(pat), reverse=True)
            for hit in hits:
                if hit.is_file():
                    return str(hit)
    return None


def _list_adb_devices(adb: str | None) -> list[dict]:
    if not adb:
        return []
    try:
        proc = subprocess.run(
            [adb, "devices", "-l"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, subprocess.SubprocessError):
        return []
    out = []
    for line in proc.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            model = next((p.split(":", 1)[1] for p in parts if p.startswith("model:")), "")
            out.append({"serial": parts[0], "state": parts[1], "model": model})
    return out


def _list_avds(emulator: str | None) -> list[str]:
    if not emulator:
        return []
    try:
        proc = subprocess.run(
            [emulator, "-list-avds"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=10,
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, subprocess.SubprocessError):
        return []
    return [line.strip() for line in proc.stdout.splitlines() if line.strip() and not line.startswith("INFO")]


def run_doctor(config_path: Path | None = None, check_omp_catalog: bool = True) -> dict:
    """Return structured health checks grouped by required vs optional capability."""
    checks: list[dict] = []

    def add(name: str, ok: bool, level: str, detail: str) -> None:
        checks.append({"check": name, "ok": ok, "level": level, "detail": detail})

    add("python>=3.11", sys.version_info >= (3, 11), "required",
        f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")

    try:
        omp_bin = discovery.omp_binary()
        add("omp binary", True, "required", omp_bin)
        if check_omp_catalog:
            try:
                models = discovery.catalog(timeout=45)
                gws = sorted(discovery.gateways(models))
                add("omp catalog", True, "required", f"{len(models)} model / {len(gws)} gateway")
            except discovery.DiscoveryError as exc:
                add("omp catalog", False, "required", str(exc))
    except discovery.DiscoveryError as exc:
        add("omp binary", False, "required", str(exc))

    if config_path is not None:
        add("v13 config", config_path.is_file(), "optional",
            str(config_path) if config_path.is_file() else "belum ada (akan dibuat otomatis saat `bb android -omp`)")

    # Static Android tools
    for tool, level, purpose in (
        ("aapt2", "recommended", "manifest & res/xml decode"),
        ("apkanalyzer", "recommended", "class index & smali fallback"),
        ("jadx", "recommended", "decompile Java/Kotlin untuk backend API & trust-seam"),
        ("apktool", "optional", "decode resource & smali lengkap"),
        ("java", "recommended", "runtime untuk jadx/apktool/apkanalyzer"),
    ):
        found = find_sdk_binary(tool)
        add(tool, bool(found), level, found or f"MISSING ({purpose})")

    # Runtime Android & traffic tools
    adb = find_sdk_binary("adb")
    emulator = find_sdk_binary("emulator")
    mitmdump = find_sdk_binary("mitmdump") or find_sdk_binary("mitmproxy")
    frida = find_sdk_binary("frida")

    add("adb", bool(adb), "recommended", adb or "MISSING (kontrol emulator/device)")
    add("mitmdump", bool(mitmdump), "optional", mitmdump or "MISSING (capture HTTPS live; fallback: import .har)")
    add("frida", bool(frida), "optional", frida or "MISSING (observasi header/auth runtime opsional)")

    avds = _list_avds(emulator)
    add("emulator/avd", bool(emulator and avds), "optional",
        f"{emulator} (AVD: {', '.join(avds)})" if avds else (f"{emulator} (belum ada AVD)" if emulator else "MISSING"))

    devs = _list_adb_devices(adb)
    online = [d for d in devs if d["state"] == "device"]
    add("adb devices", bool(online), "optional",
        ", ".join(f"{d['serial']}({d['model'] or d['state']})" for d in online) if online else "tidak ada device/emulator aktif")

    required_ok = all(c["ok"] for c in checks if c["level"] == "required")
    capabilities = {
        "interactive_omp": required_ok,
        "static_apk_basic": True,  # native AXML + zip/DEX string scanner works zero-deps
        "static_apk_deep_java": bool(find_sdk_binary("jadx")),
        "runtime_adb": bool(adb and online),
        "live_https_capture": bool(mitmdump and adb and online),
        "har_import_and_api_verify": True,
        "frida_runtime_observer": bool(frida and adb and online),
    }
    return {"ok": required_ok, "checks": checks, "capabilities": capabilities}
