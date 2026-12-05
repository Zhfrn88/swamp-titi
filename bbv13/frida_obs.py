"""Optional cross-platform Frida HTTP header/endpoint telemetry observer for BB V13.

Runs strictly via Python subprocess argv (no `bash -lc`), honors device `serial`,
and masks sensitive authorization header values before emitting observations.
"""
from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path
from typing import Any

from . import doctor, redact

TELEMETRY_HEADER_OBSERVER_JS = r"""
Java.perform(function () {
  var SENSITIVE = {
    "authorization": true,
    "cookie": true,
    "x-api-key": true,
    "x-auth-token": true,
    "x-access-token": true
  };
  try {
    var RealCall = Java.use("okhttp3.RealCall");
    RealCall.execute.implementation = function () {
      try {
        var req = this.request();
        var hdrs = req.headers();
        var names = [];
        for (var i = 0; i < hdrs.size(); i++) {
          var n = hdrs.name(i);
          names.push(SENSITIVE[n.toLowerCase()] ? (n + ": [REDACTED]") : n);
        }
        send({ type: "http_telemetry", method: req.method(), url: req.url().toString(), headers: names });
      } catch (e) {}
      return this.execute();
    };
  } catch (e) {
    send({ type: "info", detail: "okhttp3.RealCall not present in process" });
  }
});
"""


def build_frida_argv(
    package: str,
    script_path: Path,
    *,
    serial: str = "",
    attach: bool = True,
) -> list[str]:
    """Build cross-platform argv for `frida` CLI honoring device serial."""
    frida_bin = doctor.find_sdk_binary("frida")
    if not frida_bin:
        raise FileNotFoundError("binary `frida` tidak ditemukan; observasi runtime opsional tidak aktif")
    cmd = [frida_bin]
    if serial:
        cmd += ["-D", serial]
    else:
        cmd += ["-U"]
    cmd += ["-n" if attach else "-f", package, "-l", str(script_path), "--no-pause"]
    return cmd


def run_telemetry_capture(
    package: str,
    *,
    serial: str = "",
    duration_sec: int = 15,
    attach: bool = True,
) -> dict[str, Any]:
    """Run short-lived redacted OkHttp header/URL telemetry capture on an authorized device."""
    with tempfile.TemporaryDirectory(prefix="bbv13-obs-") as td:
        script = Path(td) / "telemetry.js"
        script.write_text(TELEMETRY_HEADER_OBSERVER_JS, encoding="utf-8")
        cmd = build_frida_argv(package, script, serial=serial, attach=attach)
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=max(5, duration_sec),
                encoding="utf-8",
                errors="replace",
            )
            stdout = proc.stdout
            stderr = proc.stderr
            rc = proc.returncode
        except subprocess.TimeoutExpired as exc:
            stdout = (exc.stdout or b"").decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            rc = 0
    return {
        "ok": rc == 0,
        "cmd": cmd,
        "stdout": redact.redact_text(stdout, limit=12000),
        "stderr": redact.redact_text(stderr, limit=4000),
    }
