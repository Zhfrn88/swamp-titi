"""Fixed OMP headless client & tolerant JSON parser.

Fixes ALL V10 client.py failures:
  1. Uses `--system-prompt` (not `@sys.txt` wrapped as user attachment).
  2. Captures and reports real `stderr` & exit code instead of silently dropping errors.
  3. Parses pretty-printed multi-line JSON, fenced JSON, NDJSON, and arbitrary single-object
     payloads (`operator`, `observer`, `intake`, etc.) without V10's destructive `"id"/"title"`
     filter or breaking when `expect` is a list of strings (like `intake.packages`).
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .discovery import omp_binary

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
_FENCE = re.compile(r"```(?:json|ndjson)?\s*(.*?)```", re.S | re.I)


class LLMError(RuntimeError):
    pass


def _repair_json(blob: str) -> Any | None:
    """Attempt best-effort JSON parsing with minimal safe repairs."""
    cleaned = blob.strip()
    if not cleaned:
        return None
    candidates = [
        cleaned,
        re.sub(r",(\s*[}\]])", r"\1", cleaned),
        _CTRL.sub("", cleaned),
        re.sub(r",(\s*[}\]])", r"\1", _CTRL.sub("", cleaned)),
    ]
    for candidate in candidates:
        try:
            return json.loads(candidate)
        except Exception:
            continue
    return None


def extract_balanced_objects(text: str) -> list[dict]:
    """Extract every balanced top-level `{...}` JSON object from arbitrary text."""
    out: list[dict] = []
    i, n = 0, len(text)
    while i < n:
        if text[i] != "{":
            i += 1
            continue
        depth, instr, esc, start, j = 0, False, False, i, i
        end = -1
        while j < n:
            ch = text[j]
            if instr:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    instr = False
            elif ch == '"':
                instr = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    end = j
                    break
            j += 1
        if end == -1:
            break
        parsed = _repair_json(text[start:end + 1])
        if isinstance(parsed, dict):
            out.append(parsed)
        elif isinstance(parsed, list):
            out.extend(x for x in parsed if isinstance(x, dict))
        i = end + 1
    return out


def collect_json_items(text: str, list_wrapper_key: str | None = None) -> list[dict]:
    """Parse LLM JSON output reliably across single-object, multi-line, fenced, array, or NDJSON.

    Unlike V10's `_collect`:
      - Pretty-printed single objects (`{"action": ...}`, `{"reading": ...}`) are preserved.
      - `list_wrapper_key` ONLY unwraps when the value is a list of dicts (never destroys
        an object whose `packages` key is a `list[str]`).
    """
    raw = str(text or "").strip()
    if not raw:
        return []

    def _unpack(obj: Any) -> list[dict]:
        if isinstance(obj, list):
            return [x for x in obj if isinstance(x, dict)]
        if isinstance(obj, dict):
            if (
                list_wrapper_key
                and list_wrapper_key in obj
                and isinstance(obj[list_wrapper_key], list)
                and obj[list_wrapper_key]
                and all(isinstance(x, dict) for x in obj[list_wrapper_key])
            ):
                return list(obj[list_wrapper_key])
            return [obj]
        return []

    # 1) Direct full-document JSON (covers pretty-printed single objects and JSON arrays)
    direct = _repair_json(raw)
    if direct is not None:
        items = _unpack(direct)
        if items:
            return items

    # 2) Markdown fenced blocks (```json ... ```) + any trailing unfenced JSON blocks
    fenced_items: list[dict] = []
    remainder_parts: list[str] = []
    last_end = 0
    for match in _FENCE.finditer(raw):
        remainder_parts.append(raw[last_end:match.start()])
        last_end = match.end()
        parsed = _repair_json(match.group(1))
        if parsed is not None:
            fenced_items.extend(_unpack(parsed))
        else:
            for obj in extract_balanced_objects(match.group(1)):
                fenced_items.extend(_unpack(obj))
    if fenced_items:
        remainder_parts.append(raw[last_end:])
        remainder = "\n".join(remainder_parts)
        for obj in extract_balanced_objects(remainder):
            fenced_items.extend(_unpack(obj))
        return fenced_items

    # 3) NDJSON line-by-line
    ndjson_items: list[dict] = []
    for line in raw.splitlines():
        s = line.strip().rstrip(",")
        if s.startswith("{") and s.endswith("}"):
            parsed = _repair_json(s)
            if parsed is not None:
                ndjson_items.extend(_unpack(parsed))
    if ndjson_items:
        return ndjson_items

    # 4) Fallback: scan for all balanced top-level `{...}` blocks (no destructive id/title filter!)
    scanned: list[dict] = []
    for obj in extract_balanced_objects(raw):
        scanned.extend(_unpack(obj))
    return scanned


def extract_assistant_text(stdout: str) -> tuple[str, dict, float]:
    """Parse `omp -p --mode json` event stream and extract assistant text + usage."""
    final = None
    usage: dict = {}
    secs = 0.0
    for line in (stdout or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        if ev.get("type") == "turn_end":
            final = ev.get("message") or {}
            usage = final.get("usage") or {}
            secs = float(final.get("duration") or 0.0) / 1000.0
        elif ev.get("type") == "message_end":
            msg = ev.get("message") or {}
            if msg.get("role") == "assistant":
                final = msg
                usage = msg.get("usage") or usage
    if final is None:
        return "", {}, 0.0
    texts = [c.get("text", "") for c in (final.get("content") or []) if c.get("type") == "text"]
    joined = "\n".join(texts)
    if not joined.strip() and final.get("errorMessage"):
        return f"[OMP_ERROR] {final.get('errorMessage')}", usage, secs
    return joined, usage, secs


@dataclass
class LLMRun:
    role: str
    model: str
    items: list[dict]
    text: str
    usage: dict = field(default_factory=dict)
    seconds: float = 0.0
    attempts: int = 1
    cached: bool = False
    error: str = ""
    stderr: str = ""
    fatal_gateway_error: bool = False

    def to_dict(self) -> dict:
        return {
            "role": self.role,
            "model": self.model,
            "items": len(self.items),
            "attempts": self.attempts,
            "cached": self.cached,
            "seconds": round(self.seconds, 2),
            "tokens": self.usage.get("totalTokens"),
            "error": self.error,
        }


class OMPClient:
    """Headless OMP helper for structured tasks (scope intake, batch classification, judge)."""

    def __init__(self, cache_dir: Path, timeout: int = 180, retries: int = 3, max_calls: int | None = None):
        self.binary = omp_binary()
        self.cache_dir = Path(cache_dir)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.timeout = timeout
        self.retries = max(0, int(retries))
        self.max_calls = int(max_calls) if max_calls is not None else None
        self.calls_made = 0
        self.consecutive_gateway_errors = 0

    @staticmethod
    def _cache_key(model: str, system: str, user: str) -> str:
        blob = json.dumps([model, system, user], sort_keys=True)
        return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:32]

    def ask_json(self, role: str, model: str, system: str, user: str,
                 list_wrapper_key: str | None = None, use_cache: bool = True) -> LLMRun:
        key = self._cache_key(model, system, user)
        cache_path = self.cache_dir / f"{key}.json"
        if use_cache and cache_path.is_file():
            try:
                data = json.loads(cache_path.read_text(encoding="utf-8"))
                return LLMRun(
                    role=role,
                    model=model,
                    items=data["items"],
                    text=data.get("text", ""),
                    usage=data.get("usage") or {},
                    seconds=float(data.get("seconds") or 0.0),
                    cached=True,
                )
            except (OSError, KeyError, json.JSONDecodeError):
                pass

        if self.max_calls is not None and self.calls_made >= self.max_calls:
            return LLMRun(
                role=role,
                model=model,
                items=[],
                text="",
                error=f"batas panggilan LLM ({self.max_calls}) tercapai",
                fatal_gateway_error=True,
            )

        prompt = user
        last_error = ""
        last_stderr = ""
        started = time.monotonic()

        for attempt in range(1, self.retries + 2):
            if self.max_calls is not None and self.calls_made >= self.max_calls:
                break
            self.calls_made += 1
            text, usage, _secs, rc, stderr = self._run_once(model, system, prompt)
            last_stderr = stderr
            if text.startswith("[OMP_ERROR]"):
                self.consecutive_gateway_errors += 1
                last_error = text
                if attempt <= self.retries:
                    time.sleep(0.5)
                    continue
                return LLMRun(
                    role=role,
                    model=model,
                    items=[],
                    text=text,
                    usage=usage,
                    seconds=time.monotonic() - started,
                    attempts=attempt,
                    error=last_error,
                    stderr=last_stderr[:600],
                    fatal_gateway_error=True,
                )
            if rc != 0 and not text.strip():
                self.consecutive_gateway_errors += 1
                last_error = f"omp gagal (rc={rc}): {stderr.strip()[:240] or 'tanpa stderr'}"
                if attempt <= self.retries:
                    time.sleep(0.5)
                    continue
                return LLMRun(
                    role=role,
                    model=model,
                    items=[],
                    text="",
                    seconds=time.monotonic() - started,
                    attempts=attempt,
                    error=last_error,
                    stderr=last_stderr[:600],
                    fatal_gateway_error=True,
                )

            self.consecutive_gateway_errors = 0
            items = collect_json_items(text, list_wrapper_key=list_wrapper_key)
            if items:
                elapsed = time.monotonic() - started
                run = LLMRun(
                    role=role,
                    model=model,
                    items=items,
                    text=text,
                    usage=usage,
                    seconds=elapsed,
                    attempts=attempt,
                )
                if use_cache:
                    cache_path.write_text(
                        json.dumps(
                            {"items": items, "text": text, "usage": usage, "seconds": elapsed},
                            ensure_ascii=False,
                        ),
                        encoding="utf-8",
                    )
                return run
            last_error = (
                f"output tidak mengandung JSON valid "
                f"(preview={text.strip()[:160]!r}; stderr={stderr.strip()[:120]!r})"
            )

            if "<tool_call>" in text:
                prompt = (
                    user
                    + "\n\nDILARANG memanggil tool/bash (<tool_call>). "
                    "Keluarkan HANYA 1 objek JSON valid sekarang."
                )
            else:
                prompt = (
                    user
                    + "\n\nOUTPUT SEBELUMNYA GAGAL PARSE JSON. "
                    "Keluarkan HANYA JSON valid (tanpa narasi dan tanpa penjelasan)."
                )

        return LLMRun(
            role=role,
            model=model,
            items=[],
            text="",
            seconds=time.monotonic() - started,
            attempts=self.retries + 1,
            error=last_error,
            stderr=last_stderr[:600],
        )

    def _run_once(self, model: str, system: str, user: str) -> tuple[str, dict, float, int, str]:
        workdir: Path | None = None
        if len(user) <= 6000 and "\x00" not in user:
            prompt_arg = user
        else:
            workdir = Path(tempfile.mkdtemp(prefix="bbv13-llm-", dir=str(self.cache_dir)))
            usr_path = workdir / "prompt.txt"
            usr_path.write_text(user, encoding="utf-8")
            prompt_arg = f"@{usr_path}"
        cmd = [
            self.binary,
            "-p",
            "--mode", "json",
            "--no-tools",
            "--tools", "",
            "--no-session",
            "--no-context-files",
            "--no-skills",
            "--no-rules",
            "--no-lsp",
            "--no-extensions",
            "--no-pty",
            "--system-prompt", system,
            "--model", model,
            prompt_arg,
        ]
        try:
            proc = subprocess.run(
                cmd,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=self.timeout,
                encoding="utf-8",
                errors="replace",
            )
        except subprocess.TimeoutExpired:
            return "", {}, 0.0, 124, f"timeout setelah {self.timeout}s"
        finally:
            if workdir is not None:
                shutil.rmtree(workdir, ignore_errors=True)

        text, usage, secs = extract_assistant_text(proc.stdout)
        return text, usage, secs, proc.returncode, proc.stderr or ""
