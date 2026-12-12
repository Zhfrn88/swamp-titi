"""Authorized scope policy and Third-Party Scope Firewall for BB V13 Android.

Every HTTP check must be classified against ScopePolicy:
  - IN_SCOPE_TARGET      : explicitly authorized origin (allowed)
  - THIRD_PARTY_OBSERVED : external/third-party host observed in APK or traffic (blocked by default)
  - DENIED               : explicitly denied, unsupported scheme, or private/loopback IP when
                           allow_private_lab is False
"""
from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

IN_SCOPE_TARGET = "IN_SCOPE_TARGET"
THIRD_PARTY_OBSERVED = "THIRD_PARTY_OBSERVED"
DENIED = "DENIED"


def normalize_origin(raw: str) -> str:
    """Normalize a URL or origin pattern into lowercase `scheme://host[:port]`."""
    text = str(raw or "").strip()
    if not text:
        raise ValueError("origin tidak boleh kosong")
    if "://" not in text:
        text = "https://" + text
    parsed = urlparse(text)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"skema tidak didukung: {scheme!r} (hanya http/https)")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"host tidak valid pada origin: {raw!r}")
    port = parsed.port
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    if port and not default_port:
        return f"{scheme}://{host}:{port}"
    return f"{scheme}://{host}"


def is_private_host(host: str) -> bool:
    """Return True if host is loopback, private RFC1918, link-local, or local hostname."""
    h = (host or "").strip().lower().rstrip(".")
    if not h:
        return True
    if h in ("localhost", "localhost.localdomain", "ip6-localhost", "0.0.0.0"):
        return True
    if h.endswith(".local") or h.endswith(".internal") or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def _match_origin_pattern(url_origin: str, pattern: str) -> bool:
    """Match normalized origin against exact origin or wildcard subdomain pattern."""
    u = urlparse(url_origin)
    p = urlparse(pattern)
    if u.scheme != p.scheme:
        return False
    u_port = u.port or (443 if u.scheme == "https" else 80)
    p_port = p.port or (443 if p.scheme == "https" else 80)
    if u_port != p_port:
        return False
    u_host = (u.hostname or "").lower()
    p_host = (p.hostname or "").lower()
    if p_host.startswith("*."):
        suffix = p_host[1:]  # ".example.com"
        return u_host.endswith(suffix) and len(u_host) > len(suffix)
    return u_host == p_host


@dataclass
class ScopePolicy:
    """Explicit target authorization policy enforced on every request."""

    project: str
    in_scope_origins: list[str] = field(default_factory=list)
    in_scope_packages: list[str] = field(default_factory=list)
    third_party_observed: list[str] = field(default_factory=list)
    denied_origins: list[str] = field(default_factory=list)
    allow_private_lab: bool = False
    allow_in_scope_redirects: bool = False
    max_requests_per_hypothesis: int = 120
    max_race_concurrency: int = 3
    min_interval_ms: int = 20
    accounts: dict[str, dict[str, Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.in_scope_origins = sorted({normalize_origin(o) for o in self.in_scope_origins if str(o).strip()})
        self.denied_origins = sorted({normalize_origin(o) for o in self.denied_origins if str(o).strip()})
        self.third_party_observed = sorted({
            normalize_origin(o) for o in self.third_party_observed if str(o).strip()
        })
        self.in_scope_packages = sorted({str(p).strip() for p in self.in_scope_packages if str(p).strip()})

    def authorize_origin(self, origin: str) -> str:
        norm = normalize_origin(origin)
        if norm in self.denied_origins:
            self.denied_origins.remove(norm)
        if norm in self.third_party_observed:
            self.third_party_observed.remove(norm)
        if norm not in self.in_scope_origins:
            self.in_scope_origins.append(norm)
            self.in_scope_origins.sort()
        return norm

    def deny_origin(self, origin: str) -> str:
        norm = normalize_origin(origin)
        if norm in self.in_scope_origins:
            self.in_scope_origins.remove(norm)
        if norm not in self.denied_origins:
            self.denied_origins.append(norm)
            self.denied_origins.sort()
        return norm

    def record_third_party(self, origin: str) -> str | None:
        """Record an observed third-party host without ever granting authorization."""
        try:
            norm = normalize_origin(origin)
        except ValueError:
            return None
        if any(_match_origin_pattern(norm, pat) for pat in self.in_scope_origins):
            return None
        if norm not in self.third_party_observed:
            self.third_party_observed.append(norm)
            self.third_party_observed.sort()
        return norm

    def authorize_package(self, package: str) -> str:
        pkg = str(package or "").strip()
        if not pkg or "." not in pkg:
            raise ValueError(f"nama package Android tidak valid: {package!r}")
        if pkg not in self.in_scope_packages:
            self.in_scope_packages.append(pkg)
            self.in_scope_packages.sort()
        return pkg

    def classify_url(self, url: str) -> tuple[str, str]:
        """Classify URL into IN_SCOPE_TARGET, THIRD_PARTY_OBSERVED, or DENIED."""
        parsed = urlparse(str(url or "").strip())
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("http", "https"):
            return DENIED, f"skema tidak diizinkan: {scheme!r}"
        host = (parsed.hostname or "").lower()
        if not host:
            return DENIED, "URL tidak memiliki hostname"
        try:
            origin = normalize_origin(url)
        except ValueError as exc:
            return DENIED, str(exc)

        if is_private_host(host) and not self.allow_private_lab:
            return DENIED, f"host privat/loopback diblokir ({host}); aktifkan allow_private_lab hanya untuk lab lokal"

        for denied in self.denied_origins:
            if _match_origin_pattern(origin, denied):
                return DENIED, f"origin diblokir secara eksplisit: {denied}"

        for allowed in self.in_scope_origins:
            if _match_origin_pattern(origin, allowed):
                return IN_SCOPE_TARGET, f"cocok dengan origin in-scope: {allowed}"

        if any(_match_origin_pattern(origin, tp) for tp in self.third_party_observed):
            return (
                THIRD_PARTY_OBSERVED,
                f"host pihak ketiga teramati ({origin}) diblokir oleh Third-Party Scope Firewall; "
                "otorisasi eksplisit diperlukan via `/bb-scope allow-origin`",
            )
        return (
            THIRD_PARTY_OBSERVED,
            f"origin eksternal tidak terdaftar dalam scope ({origin}); diblokir default",
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "project": self.project,
            "in_scope_origins": list(self.in_scope_origins),
            "in_scope_packages": list(self.in_scope_packages),
            "third_party_observed": list(self.third_party_observed),
            "denied_origins": list(self.denied_origins),
            "allow_private_lab": self.allow_private_lab,
            "allow_in_scope_redirects": self.allow_in_scope_redirects,
            "max_requests_per_hypothesis": self.max_requests_per_hypothesis,
            "max_race_concurrency": self.max_race_concurrency,
            "min_interval_ms": self.min_interval_ms,
            "accounts": dict(self.accounts),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScopePolicy":
        return cls(
            project=str(data.get("project") or "default"),
            in_scope_origins=list(data.get("in_scope_origins") or []),
            in_scope_packages=list(data.get("in_scope_packages") or []),
            third_party_observed=list(data.get("third_party_observed") or []),
            denied_origins=list(data.get("denied_origins") or []),
            allow_private_lab=bool(data.get("allow_private_lab", False)),
            allow_in_scope_redirects=bool(data.get("allow_in_scope_redirects", False)),
            max_requests_per_hypothesis=max(1, int(data.get("max_requests_per_hypothesis") or 120)),
            max_race_concurrency=max(2, min(int(data.get("max_race_concurrency") or 3), 24)),
            min_interval_ms=max(0, int(data.get("min_interval_ms", 20))),
            accounts=dict(data.get("accounts") or {}),
        )


def load_scope(path: Path) -> ScopePolicy | None:
    if not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return ScopePolicy.from_dict(data)


def save_scope(policy: ScopePolicy, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(policy.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return path


def write_accounts_env_template(policy: ScopePolicy, template_path: Path) -> Path:
    """Write an optional ENV-var template (never raw secrets) for single-session testing."""
    template_path.parent.mkdir(parents=True, exist_ok=True)
    env_vars: list[str] = []
    for acct_cfg in policy.accounts.values():
        for env_name in (acct_cfg.get("headers_env") or {}).values():
            if env_name not in env_vars:
                env_vars.append(str(env_name))
    if not env_vars:
        env_vars = ["BB_AUTH_A"]
    lines = [
        f"# BB V13 Android — Optional Session ENV Template ({policy.project})",
        "# Auth A/B TIDAK wajib: Android Multi-Chain, DeepLink/WebView, & Unauth/Single-Session Explore tetap berjalan tanpa ENV ini.",
        "# Opsional: isi 1 sesi aktif di shell lokal jika ingin menguji endpoint terautentikasi (JANGAN commit token asli).",
        "",
    ]
    for var in env_vars:
        lines.append(f'# PowerShell: $env:{var} = "Bearer <token-sesi-opsional>"')
        lines.append(f'# Bash/Zsh  : export {var}="Bearer <token-sesi-opsional>"')
        lines.append(f"{var}=")
        lines.append("")
    template_path.write_text("\n".join(lines), encoding="utf-8")
    return template_path
