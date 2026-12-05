"""Cross-platform argv-only Android device & emulator controller for BB V13 Android.

Unifies ADB operations across Windows and Linux without shell injection or bash
dependencies, handles Split APK pulls (`pm path`), and safely normalizes both
primitive and typed intent extras (eliminating V10's AttributeError on string extras).
"""
from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from . import doctor


class DeviceError(RuntimeError):
    pass


def _adb_bin() -> str:
    adb = doctor.find_sdk_binary("adb")
    if not adb:
        raise DeviceError("binary `adb` tidak ditemukan di PATH atau Android SDK")
    return adb


def _adb_prefix(serial: str = "") -> list[str]:
    base = [_adb_bin()]
    if serial:
        base += ["-s", serial]
    return base


def _run_adb(args: list[str], serial: str = "", timeout: int = 30) -> subprocess.CompletedProcess[str]:
    cmd = _adb_prefix(serial) + args
    try:
        return subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            encoding="utf-8",
            errors="replace",
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise DeviceError(f"eksekusi adb gagal: {exc}") from None


def list_devices() -> list[dict[str, str]]:
    proc = _run_adb(["devices", "-l"], timeout=10)
    devices: list[dict[str, str]] = []
    for line in proc.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            model = next((p.split(":", 1)[1] for p in parts if p.startswith("model:")), "")
            devices.append({"serial": parts[0], "state": parts[1], "model": model})
    return devices


def list_avds() -> list[str]:
    emu = doctor.find_sdk_binary("emulator")
    if not emu:
        return []
    try:
        proc = subprocess.run(
            [emu, "-list-avds"],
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


def normalize_intent_extras(extras: dict[str, Any] | None) -> list[str]:
    """Convert primitive or typed extra definitions into safe `am` CLI flags.

    Accepts:
      - {"key": "value"}                                -> ["--es", "key", "value"]
      - {"key": True}                                   -> ["--ez", "key", "true"]
      - {"key": 42}                                     -> ["--ei", "key", "42"]
      - {"key": 3.14}                                   -> ["--ef", "key", "3.14"]
      - {"key": {"type": "long", "value": 9999999999}}  -> ["--el", "key", "9999999999"]
    """
    type_flags = {
        "string": "--es",
        "str": "--es",
        "bool": "--ez",
        "boolean": "--ez",
        "int": "--ei",
        "integer": "--ei",
        "long": "--el",
        "float": "--ef",
        "uri": "--eu",
    }
    flags: list[str] = []
    for key, val in (extras or {}).items():
        k = str(key).strip()
        if not k:
            continue
        if isinstance(val, dict):
            etype = str(val.get("type") or "string").lower()
            evalue = val.get("value", "")
            flag = type_flags.get(etype, "--es")
            sval = "true" if isinstance(evalue, bool) and evalue else ("false" if isinstance(evalue, bool) else str(evalue))
            flags += [flag, k, sval]
        elif isinstance(val, bool):
            flags += ["--ez", k, "true" if val else "false"]
        elif isinstance(val, int):
            flags += ["--ei", k, str(val)]
        elif isinstance(val, float):
            flags += ["--ef", k, str(val)]
        elif val is not None:
            flags += ["--es", k, str(val)]
    return flags


def build_intent_argv(
    *,
    component: str = "",
    action: str = "",
    data_uri: str = "",
    extras: dict[str, Any] | None = None,
    kind: str = "activity",
    serial: str = "",
) -> list[str]:
    """Build exact argv for `adb shell am start|startservice|broadcast`."""
    subcmd = {
        "activity": "start",
        "service": "startservice",
        "broadcast": "broadcast",
        "receiver": "broadcast",
    }.get(kind.lower(), "start")
    args = ["shell", "am", subcmd]
    if action:
        args += ["-a", action]
    if data_uri:
        args += ["-d", data_uri]
    if component:
        args += ["-n", component]
    args += normalize_intent_extras(extras)
    return _adb_prefix(serial) + args


def dispatch_intent(
    *,
    component: str = "",
    action: str = "",
    data_uri: str = "",
    extras: dict[str, Any] | None = None,
    kind: str = "activity",
    serial: str = "",
) -> dict[str, Any]:
    """Execute a normalized Android intent on an attached authorized device/emulator."""
    cmd = build_intent_argv(
        component=component,
        action=action,
        data_uri=data_uri,
        extras=extras,
        kind=kind,
        serial=serial,
    )
    proc = subprocess.run(
        cmd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=20,
        encoding="utf-8",
        errors="replace",
    )
    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "cmd": cmd,
        "stdout": proc.stdout.strip(),
        "stderr": proc.stderr.strip(),
    }


def pull_package_apks(package: str, dest_dir: Path, serial: str = "") -> list[Path]:
    """Pull base and all Split APKs for an installed package from device/emulator."""
    proc = _run_adb(["shell", "pm", "path", package], serial=serial, timeout=20)
    if proc.returncode != 0:
        raise DeviceError(f"pm path gagal untuk {package}: {proc.stderr.strip() or proc.stdout.strip()}")
    remote_paths = [
        line.split(":", 1)[1].strip()
        for line in proc.stdout.splitlines()
        if line.startswith("package:") and ":" in line
    ]
    if not remote_paths:
        raise DeviceError(f"package {package} tidak ditemukan di device")

    dest_dir = Path(dest_dir).resolve()
    dest_dir.mkdir(parents=True, exist_ok=True)
    pulled: list[Path] = []
    for rp in remote_paths:
        local = dest_dir / Path(rp).name
        p = _run_adb(["pull", rp, str(local)], serial=serial, timeout=120)
        if p.returncode != 0:
            raise DeviceError(f"adb pull gagal untuk {rp}: {p.stderr.strip()}")
        pulled.append(local)
    return pulled


def configure_http_proxy(host: str, port: int, serial: str = "") -> bool:
    proc = _run_adb(["shell", "settings", "put", "global", "http_proxy", f"{host}:{port}"], serial=serial)
    return proc.returncode == 0


def clear_http_proxy(serial: str = "") -> bool:
    proc = _run_adb(["shell", "settings", "put", "global", "http_proxy", ":0"], serial=serial)
    return proc.returncode == 0
