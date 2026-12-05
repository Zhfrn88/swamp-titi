"""Live OMP model discovery without hardcoded providers.

Reads `omp models --json` directly so whatever gateways/models the operator configured
in OMP are immediately available to BB V13.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Iterable


class DiscoveryError(RuntimeError):
    pass


@dataclass(frozen=True)
class Model:
    provider: str
    selector: str
    name: str
    context: int | None
    max_out: int | None
    tools_hint: bool
    input: tuple[str, ...]

    @property
    def gateway(self) -> str:
        return self.provider

    def to_dict(self) -> dict:
        return {
            "provider": self.provider,
            "selector": self.selector,
            "name": self.name,
            "contextWindow": self.context,
            "maxTokens": self.max_out,
            "tools": self.tools_hint,
            "input": list(self.input),
        }


def omp_binary() -> str:
    for candidate in (
        os.environ.get("OMP_BIN"),
        shutil.which("omp"),
        os.path.expandvars(r"%LOCALAPPDATA%\omp\omp.exe"),
        "/usr/local/bin/omp",
    ):
        if candidate and os.path.isfile(candidate):
            return candidate
    raise DiscoveryError("binary omp tidak ditemukan di PATH (set OMP_BIN bila perlu)")


def catalog(timeout: int = 90) -> list[Model]:
    """Return every chat model OMP currently knows, deduplicated by selector."""
    proc = subprocess.run(
        [omp_binary(), "models", "--json"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        raise DiscoveryError(f"omp models gagal (rc={proc.returncode}): {proc.stderr.strip()[:300]}")
    try:
        payload = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise DiscoveryError("omp models mengembalikan output non-JSON") from exc
    rows = payload.get("models") if isinstance(payload, dict) else payload
    if not isinstance(rows, list):
        raise DiscoveryError("format katalog omp tidak dikenali")

    seen: dict[str, Model] = {}
    for row in rows:
        if not isinstance(row, dict) or row.get("kind") not in (None, "chat"):
            continue
        selector = row.get("selector")
        provider = row.get("provider")
        if not selector or not provider:
            continue
        seen[selector] = Model(
            provider=str(provider),
            selector=str(selector),
            name=str(row.get("name") or selector),
            context=row.get("contextWindow"),
            max_out=row.get("maxTokens"),
            tools_hint=bool(row.get("tools", True)),
            input=tuple(row.get("input") or ("text",)),
        )
    if not seen:
        raise DiscoveryError("katalog model omp kosong")
    return sorted(seen.values(), key=lambda m: (m.provider, m.selector))


def gateways(models: Iterable[Model]) -> dict[str, list[Model]]:
    grouped: dict[str, list[Model]] = {}
    for model in models:
        grouped.setdefault(model.gateway, []).append(model)
    return grouped


VARIANT_PENALTIES = {
    "nvfp4": 6, "fp8": 6, "int4": 6, "int8": 6, "gguf": 8, "awq": 6, "gptq": 6,
    "bnb": 6, "quantized": 6, "q4": 4, "q8": 4,
    "experimental": 3, "exp": 2, "preview": 2, "beta": 2, "test": 2, "deprecated": 8,
}


def _words(text: str) -> list[str]:
    return [w for w in re.split(r"[^a-z0-9.]+", text.lower()) if w]


def _normalize(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def find(models: Iterable[Model], query: str, require_tools: bool = False) -> list[Model]:
    """Rank models for a free-text query or exact selector."""
    raw = str(query or "").strip()
    if not raw:
        return []
    model_list = [m for m in models if (not require_tools or m.tools_hint)]
    for m in model_list:
        if m.selector.lower() == raw.lower():
            return [m]

    terms = _words(raw)
    if not terms:
        return []
    query_norm = _normalize(raw)
    query_words = set(terms)

    scored: list[tuple[float, Model]] = []
    for model in model_list:
        haystack = f"{model.gateway} {model.selector} {model.name}"
        hay_norm = _normalize(haystack)
        if not all(_normalize(term) in hay_norm for term in terms):
            continue

        score = 10.0 * len(terms)
        score -= abs(len(hay_norm) - len(query_norm)) * 0.05

        id_words = set(_words(model.selector.split("/", 1)[-1]))
        for variant, penalty in VARIANT_PENALTIES.items():
            if variant in id_words and variant not in query_words:
                score -= penalty

        leaf = _normalize(model.selector.split("/", 1)[-1])
        if any(leaf.startswith(_normalize(term)) for term in terms):
            score += 2.0

        if model.context:
            score += min(model.context / 1_000_000, 1.5)

        scored.append((score, model))

    scored.sort(key=lambda pair: (-pair[0], len(pair[1].selector)))
    return [model for _, model in scored]


def describe(model: Model) -> str:
    ctx = f"{model.context // 1000}K" if model.context else "?"
    out = f"{model.max_out // 1000}K" if model.max_out else "?"
    tools = "tools" if model.tools_hint else "no-tools"
    return f"{model.selector}  [{ctx} ctx / {out} out / {tools}] {model.name}"
