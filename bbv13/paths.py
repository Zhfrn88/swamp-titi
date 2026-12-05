"""Canonical filesystem layout for BB V13 Android.

Single source of truth for global config (~/.bbv13) and per-engagement directories
(engagements/<slug>/...). Eliminates V10's double-nested aichain/aichain/ path bugs.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


def package_root() -> Path:
    """Directory containing the BB V13 installation (prompts/, omp_ext/, .omp/)."""
    return Path(__file__).resolve().parents[1]


def workspace_root() -> Path:
    """Active workspace root holding engagements/ and .omp/config.yml."""
    override = os.environ.get("BBV13_ROOT")
    if override:
        return Path(override).expanduser().resolve()
    return package_root()


def global_config_dir() -> Path:
    """User-level persistent config directory (~/.bbv13)."""
    override = os.environ.get("BBV13_HOME")
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".bbv13").resolve()


def global_config_path() -> Path:
    return global_config_dir() / "config.json"


def validate_slug(slug: str) -> str:
    clean = str(slug or "").strip().lower()
    if not SLUG_RE.fullmatch(clean):
        raise ValueError(
            f"slug tidak valid: {slug!r} (gunakan huruf kecil, angka, tanda hubung, 1-63 karakter)"
        )
    return clean


class EngagementPaths:
    """All canonical paths inside engagements/<slug>/."""

    def __init__(self, root: Path, slug: str):
        self.root = Path(root).resolve()
        self.slug = validate_slug(slug)
        self.base = self.root / "engagements" / self.slug

    @property
    def scope_file(self) -> Path:
        return self.base / "scope.json"

    @property
    def state_file(self) -> Path:
        return self.base / "state.json"

    @property
    def accounts_template(self) -> Path:
        return self.base / "accounts.env.template"

    @property
    def project_config_file(self) -> Path:
        return self.base / "project_config.json"

    @property
    def omp_overlay_file(self) -> Path:
        return self.base / "omp-overlay.yml"

    @property
    def known_issues_file(self) -> Path:
        return self.base / "known_issues.json"

    @property
    def preflight_file(self) -> Path:
        return self.base / "preflight.json"

    @property
    def lessons_file(self) -> Path:
        return self.base / "lessons.json"

    @property
    def contracts_file(self) -> Path:
        return self.traffic_dir / "contracts.json"

    @property
    def sessions_dir(self) -> Path:
        return self.base / "sessions"

    @property
    def apk_dir(self) -> Path:
        return self.base / "apk"

    @property
    def apk_current_dir(self) -> Path:
        return self.apk_dir / "current"

    @property
    def apk_previous_dir(self) -> Path:
        return self.apk_dir / "previous"

    @property
    def apk_delta_file(self) -> Path:
        return self.apk_dir / "delta.json"

    @property
    def traffic_dir(self) -> Path:
        return self.base / "traffic"

    @property
    def hypotheses_dir(self) -> Path:
        return self.base / "hypotheses"

    @property
    def evidence_dir(self) -> Path:
        return self.base / "evidence"

    @property
    def reports_dir(self) -> Path:
        return self.base / "reports"

    @property
    def cache_dir(self) -> Path:
        return self.base / "cache"

    @property
    def audit_log_file(self) -> Path:
        return self.base / "audit.jsonl"

    def hypothesis_file(self, hid: str) -> Path:
        return self.hypotheses_dir / f"{hid}.json"

    def hypothesis_evidence_dir(self, hid: str) -> Path:
        return self.evidence_dir / hid

    def report_file(self, hid: str) -> Path:
        return self.reports_dir / f"{hid}.md"

    def ensure_dirs(self) -> None:
        for d in (
            self.base,
            self.sessions_dir,
            self.apk_current_dir,
            self.apk_previous_dir,
            self.traffic_dir,
            self.hypotheses_dir,
            self.evidence_dir,
            self.reports_dir,
            self.cache_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
