#!/usr/bin/env python3
"""Zero-leak local session credential store for BB V13.2 Android.

Stores authorized test-account headers (`BB_AUTH_A`, `BB_AUTH_B`, optional
`BB_COOKIE_A`, `BB_COOKIE_B`) strictly inside `~/.bbv13/secrets/<project>.env`
with `chmod 700` dir and `chmod 600` file permissions.

NEVER prints raw tokens, cookies, or secrets to stdout, stderr, or logs.

Usage:
  # Extract Account A Authorization/Cookie from a local `.har` capture + build contracts.json:
  python3 scripts/save_session.py --project my-target --account a --har /path/to/account_a.har

  # Or paste Authorization header silently (hidden stdin, never echoed):
  python3 scripts/save_session.py --project my-target --account a --prompt-auth
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import shlex
import stat
import sys
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bbv13 import contracts, paths, scope as scope_mod


def _secrets_file(project: str) -> Path:
    sec_dir = paths.global_config_dir() / "secrets"
    sec_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(sec_dir, 0o700)
    except OSError:
        pass
    return sec_dir / f"{paths.validate_slug(project)}.env"


def _load_existing_env(env_path: Path) -> dict[str, str]:
    data: dict[str, str] = {}
    if not env_path.is_file():
        return data
    for line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if s.startswith("export "):
            s = s[len("export "):].strip()
        if "=" not in s:
            continue
        k, v = s.split("=", 1)
        k = k.strip()
        v = v.strip()
        try:
            parsed = shlex.split(v)
            val = parsed[0] if parsed else ""
        except ValueError:
            val = v.strip("'\"")
        if k:
            data[k] = val
    return data


def _save_env(env_path: Path, data: dict[str, str]) -> None:
    lines = [
        "# BB V13.2 Local Secret Session Store (chmod 600) — NEVER commit or print",
    ]
    for k in sorted(data):
        lines.append(f"export {k}={shlex.quote(data[k])}")
    tmp = env_path.with_suffix(".env.tmp")
    tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    os.replace(tmp, env_path)
    try:
        os.chmod(env_path, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass


def _fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:10]


def _extract_from_har(har_path: Path, pol: scope_mod.ScopePolicy | None) -> tuple[str, str, list[str]]:
    """Find the most recent in-scope Authorization and Cookie headers from a `.har` archive."""
    raw = json.loads(har_path.read_text(encoding="utf-8"))
    entries = (raw.get("log") or {}).get("entries") or []
    best_auth = ""
    best_cookie = ""
    matched_hosts: set[str] = set()

    for entry in entries:
        req = entry.get("request") or {}
        url = str(req.get("url") or "").strip()
        if not url:
            continue
        if pol is not None:
            cat, _ = pol.classify_url(url)
            if cat != scope_mod.IN_SCOPE_TARGET:
                continue
        host = (urlparse(url).hostname or "").lower()
        hdrs = {
            str(h.get("name") or "").strip().lower(): str(h.get("value") or "").strip()
            for h in (req.get("headers") or [])
        }
        auth = hdrs.get("authorization") or ""
        cookie = hdrs.get("cookie") or ""
        if auth:
            best_auth = auth
            if host:
                matched_hosts.add(host)
        if cookie:
            best_cookie = cookie
            if host:
                matched_hosts.add(host)
    return best_auth, best_cookie, sorted(matched_hosts)


def main() -> int:
    ap = argparse.ArgumentParser(description="Simpan sesi akun uji BB V13 secara lokal tanpa mencetak rahasia")
    ap.add_argument("--project", required=True, help="Slug proyek (mis. my-target)")
    ap.add_argument("--account", required=True, choices=("a", "b"), help="Akun uji: a atau b")
    ap.add_argument("--har", default="", help="Path file .har milik akun uji")
    ap.add_argument("--prompt-auth", action="store_true", help="Input header Authorization secara tersembunyi (tanpa echo)")
    ap.add_argument("--prompt-cookie", action="store_true", help="Input header Cookie secara tersembunyi (tanpa echo)")
    args = ap.parse_args()

    slug = paths.validate_slug(args.project)
    ep = paths.EngagementPaths(paths.workspace_root(), slug)
    pol = scope_mod.load_scope(ep.scope_file)
    acct = args.account.upper()

    auth_val = ""
    cookie_val = ""
    matched_hosts: list[str] = []

    if args.har:
        har_p = Path(args.har).expanduser().resolve()
        if not har_p.is_file():
            print(f"[error] file HAR tidak ditemukan: {har_p}", file=sys.stderr)
            return 1
        auth_val, cookie_val, matched_hosts = _extract_from_har(har_p, pol)
        # Also build redacted contracts.json automatically
        ep.ensure_dirs()
        c_res = contracts.build_contracts_from_har(har_p, ep.contracts_file, scope_policy=pol)
        print(
            f"[contracts] tersimpan di {ep.contracts_file} "
            f"(in_scope={c_res['in_scope_contracts']}, flow_steps={len(c_res['chronological_flow'])}, redacted=True)"
        )

    if args.prompt_auth:
        entered = getpass.getpass(f"Tempel header Authorization akun {acct} (tersembunyi, contoh 'Bearer ...'): ").strip()
        if entered:
            auth_val = entered

    if args.prompt_cookie:
        entered = getpass.getpass(f"Tempel header Cookie akun {acct} (tersembunyi): ").strip()
        if entered:
            cookie_val = entered

    if not auth_val and not cookie_val:
        print(
            f"[warn] tidak ada header Authorization/Cookie in-scope yang ditemukan untuk akun {acct}. "
            "Pastikan login selesai & ada request ke origin in-scope (atau gunakan --prompt-auth).",
            file=sys.stderr,
        )
        return 1

    env_path = _secrets_file(slug)
    env_data = _load_existing_env(env_path)
    if auth_val:
        env_data[f"BB_AUTH_{acct}"] = auth_val
    if cookie_val:
        env_data[f"BB_COOKIE_{acct}"] = cookie_val
    _save_env(env_path, env_data)

    print(f"[ok] Sesi akun {acct} disimpan aman ke {env_path} (chmod 600, tidak dicetak):")
    if auth_val:
        print(f"  - BB_AUTH_{acct}   : SAVED (len={len(auth_val)}, sha256={_fingerprint(auth_val)}...)")
    if cookie_val:
        print(f"  - BB_COOKIE_{acct} : SAVED (len={len(cookie_val)}, sha256={_fingerprint(cookie_val)}...)")
    if matched_hosts:
        print(f"  - In-scope hosts : {', '.join(matched_hosts)}")
    print(f"Aktifkan di shell sebelum menjalankan BB V13: source {env_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
