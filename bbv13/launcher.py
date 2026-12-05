"""Launcher for `bb android -omp`.

Responsibilities:
  1. Load persistent role/model config (~/.bbv13/config.json), or bootstrap once from
     the live OMP catalog if no config exists yet.
  2. Synchronize OMP project overlay (.omp/config.yml + project omp-overlay.yml).
  3. Find the latest session file when `--resume` is requested.
  4. Launch interactive OMP with official flags: --config, --extension,
     --append-system-prompt, --session-dir, and optional --restore / --max-time.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from . import config as cfg_mod
from . import discovery, paths


def _latest_session(sessions_dir: Path) -> Path | None:
    if not sessions_dir.is_dir():
        return None
    files = sorted(sessions_dir.glob("*.jsonl"), key=lambda p: p.stat().st_mtime, reverse=True)
    return files[0] if files else None


def repair_session_tail(session_file: Path) -> int:
    """Trim dangling trailing `stopReason=error` turn (e.g. 408 timeout) before `--restore`.

    Saves a one-time backup under `sessions_backup/` and returns the number of lines trimmed.
    """
    if not session_file.is_file():
        return 0
    try:
        lines = session_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return 0
    if not lines:
        return 0

    cut_idx: int | None = None
    for i in range(len(lines) - 1, max(-1, len(lines) - 20), -1):
        try:
            ev = json.loads(lines[i])
        except json.JSONDecodeError:
            continue
        msg = ev.get("message") if isinstance(ev.get("message"), dict) else ev
        role = msg.get("role")
        stop = msg.get("stopReason")
        if role == "assistant" and stop == "error":
            cut_idx = i
            break
        if role == "assistant" and stop not in ("error", "aborted", None):
            break

    if cut_idx is None:
        return 0

    bak_dir = session_file.parent.parent / "sessions_backup"
    bak_dir.mkdir(parents=True, exist_ok=True)
    bak = bak_dir / session_file.name
    if not bak.is_file():
        shutil.copy2(session_file, bak)

    trimmed = lines[:cut_idx]
    tmp = session_file.with_suffix(".jsonl.tmp")
    tmp.write_text("\n".join(trimmed) + ("\n" if trimmed else ""), encoding="utf-8")
    os.replace(tmp, session_file)
    return len(lines) - len(trimmed)


def ensure_config(preset: str = "balanced", cfg_path: Path | None = None) -> tuple[cfg_mod.V13Config, bool]:
    """Load persisted config or bootstrap from live OMP catalog once. Returns (cfg, created)."""
    existing = cfg_mod.load_config(cfg_path)
    if existing is not None:
        return existing, False
    models = discovery.catalog()
    created = cfg_mod.build_default_from_catalog(models, preset=preset)
    cfg_mod.save_config(created, cfg_path)
    return created, True


def build_omp_command(
    workspace: Path,
    cfg: cfg_mod.V13Config,
    project: str = "",
    resume: bool = False,
    max_time: str = "",
    initial_prompt: str = "",
) -> tuple[list[str], dict[str, str], Path]:
    """Build exact argv + env for interactive OMP session (pure & unit-testable)."""
    pkg_root = paths.package_root()
    ext_file = pkg_root / "omp_ext" / "bbv13.ts"
    prompt_file = pkg_root / "prompts" / "orchestrator_append.md"

    # Always sync workspace .omp/config.yml so subagents (@analyst, @verifier, etc.) resolve roles.
    workspace_omp = workspace / ".omp" / "config.yml"
    cfg_mod.sync_omp_overlay(cfg, workspace_omp)

    overlay_path = workspace_omp
    sessions_dir = workspace / ".bbv13" / "sessions"
    if project:
        ep = paths.EngagementPaths(workspace, project)
        ep.ensure_dirs()
        overlay_path = ep.omp_overlay_file
        cfg_mod.sync_omp_overlay(cfg, overlay_path)
        sessions_dir = ep.sessions_dir
    else:
        sessions_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        discovery.omp_binary(),
        "--config", str(overlay_path),
        "--extension", str(ext_file),
        "--session-dir", str(sessions_dir),
    ]
    if prompt_file.is_file():
        cmd += ["--append-system-prompt", str(prompt_file)]
    if cfg.roles.get("orchestrator"):
        cmd += ["--model", cfg.roles["orchestrator"]]
    if max_time:
        cmd += ["--max-time", max_time]

    if resume:
        latest = _latest_session(sessions_dir)
        if latest is not None:
            repair_session_tail(latest)
            cmd += ["--restore", str(latest)]
        else:
            cmd += ["--continue"]

    if initial_prompt and not resume:
        cmd.append(initial_prompt)

    env = dict(os.environ)
    env["BBV13_ROOT"] = str(workspace)
    env["BBV13_PYTHON"] = sys.executable
    env["BBV13_CLI"] = str(pkg_root / "bb")
    if project:
        env["BBV13_PROJECT"] = project
    return cmd, env, overlay_path


def launch_interactive(
    workspace: Path,
    project: str = "",
    apk: str = "",
    apk_old: str = "",
    resume: bool = False,
    preset: str = "balanced",
    max_time: str = "",
    dry_run: bool = False,
) -> dict:
    """Synchronize persisted config and start the interactive OMP terminal session."""
    cfg, created = ensure_config(preset=preset)
    effective_project = project or cfg.default_project
    if project and project != cfg.default_project:
        cfg.default_project = project
        cfg_mod.save_config(cfg)

    hints = []
    if effective_project:
        hints.append(f"Proyek aktif: {effective_project}")
    if apk:
        hints.append(f"APK saat ini: {apk}")
    if apk_old:
        hints.append(f"APK sebelumnya (untuk delta): {apk_old}")
    initial_prompt = ""
    if hints and not resume:
        initial_prompt = (
            "Sesi BB V13 Android dimulai. " + " | ".join(hints) + ". "
            "Cek status workspace & scope terlebih dahulu, tampilkan ringkasan singkat kesiapan, "
            "dan mulai alur otonom sesuai aturan BB V13."
        )

    cmd, env, overlay = build_omp_command(
        workspace=workspace,
        cfg=cfg,
        project=effective_project,
        resume=resume,
        max_time=max_time,
        initial_prompt=initial_prompt,
    )

    info = {
        "created_default_config": created,
        "config_path": str(paths.global_config_path()),
        "overlay_path": str(overlay),
        "project": effective_project,
        "roles": dict(cfg.roles),
        "cmd": cmd,
    }
    if dry_run:
        return info

    print("=== BB V13 Android (OMP Interactive) ===")
    print(f"config : {info['config_path']}" + (" (baru dibuat dari katalog OMP)" if created else ""))
    for role in cfg_mod.ROLES:
        print(f"  {role:<13} -> {cfg.roles.get(role, '-')}")
    print("Perintah cepat di dalam OMP: /bb-models · /bb-roles · /bb-assign · /bb-scope · /bb-status · /bb-doctor")
    print()

    proc = subprocess.run(cmd, cwd=str(workspace), env=env)
    info["returncode"] = proc.returncode
    return info
