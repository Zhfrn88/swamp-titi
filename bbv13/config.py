"""Persistent per-role model & task-assignment configuration for BB V13 Android.

Stored at ~/.bbv13/config.json (global default) with optional per-project overrides
inside engagements/<slug>/project_config.json, and synced automatically to OMP's
`.omp/config.yml` / `omp-overlay.yml` so users configure roles once and reuse them.
"""
from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import discovery, paths

ROLES: tuple[str, ...] = (
    "orchestrator",
    "analyst",
    "collector",
    "verifier",
    "skeptic",
)

ROLE_ALIASES: dict[str, str] = {
    "hunter": "analyst",
    "explorer": "analyst",
    "judge": "skeptic",
    "reviewer": "skeptic",
}

DEFAULT_TRACKS: tuple[str, ...] = (
    "backend_auth_trust",
    "cross_tenant_api",
    "third_party_binding",
    "workflow_state_integrity",
    "apk_version_delta",
)

DEPRIORITIZED_BY_DEFAULT: tuple[str, ...] = (
    "generic_manifest_checklist",
    "webview_low_impact",
    "ssl_pinning_absent_only",
    "root_detection_absent_only",
)


class ConfigError(RuntimeError):
    pass


@dataclass
class TaskAssignment:
    """User-configurable task division and focus rules persisted across sessions."""

    enabled_tracks: list[str] = field(default_factory=lambda: list(DEFAULT_TRACKS))
    deprioritized_classes: list[str] = field(default_factory=lambda: list(DEPRIORITIZED_BY_DEFAULT))
    role_responsibilities: dict[str, str] = field(default_factory=lambda: {
        "orchestrator": "Scope understanding, prioritization, task delegation, pivot/pruning, checkpointing",
        "analyst": "Split-APK & version-delta indexing, API route & third-party trust-seam extraction",
        "collector": "Authorized ADB/emulator control, scoped HTTPS/HAR traffic correlation, telemetry observation",
        "verifier": "Guarded A/B differential, cross-tenant, and authoritative state-readback verification",
        "skeptic": "Independent evidence audit, normal-behavior discrimination, duplicate-risk assessment",
    })
    max_parallel_workers: int = 3
    max_attempts_per_hypothesis: int = 4
    require_independent_skeptic: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled_tracks": list(self.enabled_tracks),
            "deprioritized_classes": list(self.deprioritized_classes),
            "role_responsibilities": dict(self.role_responsibilities),
            "max_parallel_workers": self.max_parallel_workers,
            "max_attempts_per_hypothesis": self.max_attempts_per_hypothesis,
            "require_independent_skeptic": self.require_independent_skeptic,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "TaskAssignment":
        raw = data or {}
        base = cls()
        return cls(
            enabled_tracks=list(raw.get("enabled_tracks") or base.enabled_tracks),
            deprioritized_classes=list(raw.get("deprioritized_classes") or base.deprioritized_classes),
            role_responsibilities={
                **base.role_responsibilities,
                **{str(k): str(v) for k, v in (raw.get("role_responsibilities") or {}).items()},
            },
            max_parallel_workers=max(1, min(int(raw.get("max_parallel_workers") or base.max_parallel_workers), 8)),
            max_attempts_per_hypothesis=max(1, min(int(raw.get("max_attempts_per_hypothesis") or base.max_attempts_per_hypothesis), 12)),
            require_independent_skeptic=bool(raw.get("require_independent_skeptic", True)),
        )


@dataclass
class V13Config:
    version: int = 13
    default_project: str = ""
    roles: dict[str, str] = field(default_factory=dict)
    assignment: TaskAssignment = field(default_factory=TaskAssignment)
    runtime_mode: str = "local"  # local | hybrid-kali
    preferred_device: str = ""
    proxy_port: int = 8080

    def validate(self, available_selectors: set[str] | None = None) -> list[str]:
        """Validate config invariants; returns non-fatal warnings and raises on invalid structure."""
        warnings: list[str] = []
        missing_roles = [r for r in ROLES if not self.roles.get(r)]
        if missing_roles:
            raise ConfigError(f"role belum punya model: {', '.join(missing_roles)}")
        if available_selectors:
            unknown = {r: s for r, s in self.roles.items() if s not in available_selectors}
            if unknown:
                warnings.append(f"model tidak ditemukan di katalog OMP aktif: {unknown}")
        if (
            self.assignment.require_independent_skeptic
            and self.roles.get("skeptic") == self.roles.get("verifier")
            and len(set(self.roles.values())) > 1
        ):
            warnings.append(
                "skeptic memakai model yang sama dengan verifier; gunakan model berbeda untuk independensi"
            )
        return warnings

    def enforce_independent_skeptic(self, catalog_models: list[discovery.Model]) -> bool:
        """If >1 distinct model exists and skeptic==verifier, rotate skeptic to another model (preferring another gateway)."""
        if not self.assignment.require_independent_skeptic:
            return False
        verifier_sel = self.roles.get("verifier", "")
        if not verifier_sel or self.roles.get("skeptic") != verifier_sel:
            return False
        verifier_gw = verifier_sel.split("/", 1)[0] if "/" in verifier_sel else ""
        # Prefer a model from a different gateway first for true independence & resilience
        for m in catalog_models:
            if m.selector != verifier_sel and m.gateway != verifier_gw:
                self.roles["skeptic"] = m.selector
                return True
        for m in catalog_models:
            if m.selector != verifier_sel:
                self.roles["skeptic"] = m.selector
                return True
        return False

    def selectors(self) -> list[str]:
        return sorted({s for s in self.roles.values() if s})

    def to_omp_overlay(self) -> dict[str, Any]:
        """Build an OMP config overlay mapping BB V13 roles + OMP standard roles."""
        primary = self.roles.get("orchestrator") or next(iter(self.roles.values()), "")
        fast = self.roles.get("collector") or primary
        deep = self.roles.get("skeptic") or primary
        model_roles: dict[str, str] = {
            "default": primary,
            "plan": primary,
            "slow": deep,
            "smol": fast,
        }
        for role in ROLES:
            if self.roles.get(role):
                model_roles[role] = self.roles[role]
        # Friendly aliases (`@hunter`, `@judge`) inside OMP
        if self.roles.get("analyst"):
            model_roles["hunter"] = self.roles["analyst"]
        if self.roles.get("skeptic"):
            model_roles["judge"] = self.roles["skeptic"]
        return {
            "modelRoleStorage": "project",
            "modelRoles": model_roles,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "default_project": self.default_project,
            "roles": {r: self.roles.get(r, "") for r in ROLES},
            "assignment": self.assignment.to_dict(),
            "runtime_mode": self.runtime_mode,
            "preferred_device": self.preferred_device,
            "proxy_port": self.proxy_port,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "V13Config":
        raw_roles = data.get("roles") or {}
        roles = {r: str(raw_roles.get(r) or "") for r in ROLES}
        return cls(
            version=int(data.get("version") or 13),
            default_project=str(data.get("default_project") or ""),
            roles=roles,
            assignment=TaskAssignment.from_dict(data.get("assignment")),
            runtime_mode=str(data.get("runtime_mode") or "local"),
            preferred_device=str(data.get("preferred_device") or ""),
            proxy_port=int(data.get("proxy_port") or 8080),
        )


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return path


def load_config(path: Path | None = None) -> V13Config | None:
    target = path or paths.global_config_path()
    if not target.is_file():
        return None
    try:
        return V13Config.from_dict(json.loads(target.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
        raise ConfigError(f"config rusak di {target}: {exc}") from None


def save_config(cfg: V13Config, path: Path | None = None) -> Path:
    target = path or paths.global_config_path()
    return _atomic_write_json(target, cfg.to_dict())


def sync_omp_overlay(cfg: V13Config, overlay_path: Path) -> Path:
    """Write OMP overlay config (valid JSON is valid YAML 1.2) atomically."""
    current: dict[str, Any] = {}
    if overlay_path.is_file():
        try:
            loaded = json.loads(overlay_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                current = loaded
        except (OSError, json.JSONDecodeError):
            current = {}
    current.pop("enabledModels", None)
    current.update(cfg.to_omp_overlay())
    return _atomic_write_json(overlay_path, current)


def build_default_from_catalog(models: list[discovery.Model], preset: str = "balanced") -> V13Config:
    """Create a sensible saved role configuration from the live OMP catalog.

    Preserves model independence between `verifier` and `skeptic` whenever >=2 models exist.
    """
    if not models:
        raise ConfigError("katalog OMP kosong; tidak dapat membentuk konfigurasi default")

    tool_models = [m for m in models if m.tools_hint] or list(models)
    # Sort by context window descending, preferring non-quantized models.
    ranked = sorted(
        tool_models,
        key=lambda m: (
            -(m.context or 0),
            1 if any(v in m.selector.lower() for v in discovery.VARIANT_PENALTIES) else 0,
            m.selector,
        ),
    )
    primary_m = ranked[0]
    primary = primary_m.selector
    # Prefer distinct gateways for secondary & tertiary so one gateway quota wall doesn't stall all roles
    other_gw = [m for m in ranked[1:] if m.gateway != primary_m.gateway]
    secondary_m = other_gw[0] if other_gw else (ranked[1] if len(ranked) > 1 else primary_m)
    secondary = secondary_m.selector
    third_gw = [m for m in ranked[1:] if m.gateway not in (primary_m.gateway, secondary_m.gateway)]
    tertiary = third_gw[0].selector if third_gw else (ranked[2].selector if len(ranked) > 2 else secondary)

    if preset == "single":
        roles = {r: primary for r in ROLES}
    elif preset == "free-fast":
        free_models = [m.selector for m in ranked if "free" in m.selector.lower() or "flash" in m.selector.lower()]
        p1 = free_models[0] if free_models else primary
        p2 = free_models[1] if len(free_models) > 1 else secondary
        roles = {
            "orchestrator": p1,
            "analyst": p1,
            "collector": p2,
            "verifier": p1,
            "skeptic": p2 if p2 != p1 else secondary,
        }
    else:  # balanced
        roles = {
            "orchestrator": primary,
            "analyst": primary,
            "collector": tertiary,
            "verifier": primary,
            "skeptic": secondary,
        }

    cfg = V13Config(roles=roles)
    if preset != "single":
        cfg.enforce_independent_skeptic(models)
    return cfg


def normalize_role_name(role: str) -> str:
    key = role.strip().lower()
    return ROLE_ALIASES.get(key, key)


def update_role_model(cfg: V13Config, role: str, query_or_selector: str,
                      models: list[discovery.Model]) -> str:
    """Resolve query/selector against live catalog and assign to one role (or `all`)."""
    role_key = normalize_role_name(role)
    if role_key != "all" and role_key not in ROLES:
        raise ConfigError(f"role tidak dikenal: {role!r} (pilihan: {', '.join(ROLES)}, hunter, judge, all)")
    matches = discovery.find(models, query_or_selector, require_tools=(role_key not in ("skeptic",)))
    if not matches:
        matches = discovery.find(models, query_or_selector, require_tools=False)
    if not matches:
        raise ConfigError(f"tidak ada model cocok {query_or_selector!r} di katalog OMP")
    chosen = matches[0].selector
    if role_key == "all":
        for r in ROLES:
            cfg.roles[r] = chosen
    else:
        cfg.roles[role_key] = chosen
    return chosen
