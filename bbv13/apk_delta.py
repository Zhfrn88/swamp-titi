"""APK version-delta comparator (`old.apk` vs `new.apk`) for BB V13 Android.

Surfaces newly added endpoints, API routes, manifest components, classes, and
third-party SDK integrations so the orchestrator prioritizes fresh attack surface
with lower duplicate competition.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from .store import atomic_write_json


def _comp_key(comp: dict[str, Any]) -> str:
    return f"{comp.get('type', '')}:{comp.get('name', '')}"


def compute_delta(
    old_index: dict[str, Any],
    new_index: dict[str, Any],
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Compute structured differences between previous and current APK indices."""
    old_urls = set(old_index.get("urls") or [])
    new_urls = set(new_index.get("urls") or [])

    old_paths = set(old_index.get("api_paths") or [])
    new_paths = set(new_index.get("api_paths") or [])

    old_classes = set(old_index.get("classes") or [])
    new_classes = set(new_index.get("classes") or [])

    old_perms = set(old_index.get("permissions") or [])
    new_perms = set(new_index.get("permissions") or [])

    old_sdks = set(old_index.get("third_party_sdks") or [])
    new_sdks = set(new_index.get("third_party_sdks") or [])

    old_deeplinks = set(old_index.get("deeplinks") or [])
    new_deeplinks = set(new_index.get("deeplinks") or [])

    old_comps = {_comp_key(c): c for c in (old_index.get("components") or [])}
    new_comps = {_comp_key(c): c for c in (new_index.get("components") or [])}

    added_components = [new_comps[k] for k in sorted(set(new_comps) - set(old_comps))]
    newly_exported = [
        new_comps[k]
        for k in sorted(set(new_comps) & set(old_comps))
        if bool(new_comps[k].get("exported")) and not bool(old_comps[k].get("exported"))
    ]

    delta: dict[str, Any] = {
        "package": new_index.get("package") or old_index.get("package") or "",
        "old_version": f"{old_index.get('version_name', '')} ({old_index.get('version_code', '')})".strip(),
        "new_version": f"{new_index.get('version_name', '')} ({new_index.get('version_code', '')})".strip(),
        "added_urls": sorted(new_urls - old_urls),
        "removed_urls": sorted(old_urls - new_urls),
        "added_api_paths": sorted(new_paths - old_paths),
        "removed_api_paths": sorted(old_paths - new_paths),
        "added_classes": sorted(new_classes - old_classes)[:1000],
        "added_permissions": sorted(new_perms - old_perms),
        "added_sdks": sorted(new_sdks - old_sdks),
        "added_deeplinks": sorted(new_deeplinks - old_deeplinks),
        "added_components": added_components,
        "newly_exported_components": newly_exported,
        "has_backend_delta": bool(
            (new_urls - old_urls)
            or (new_paths - old_paths)
            or (new_sdks - old_sdks)
        ),
    }

    if output_path is not None:
        atomic_write_json(output_path, delta)
    return delta
