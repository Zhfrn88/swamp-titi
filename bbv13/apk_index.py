"""Split-APK & zero-dependency static Android indexer for BB V13 Android.

Supports:
  - Single `.apk`
  - Directory of Split APKs (`base.apk` + `split_*.apk`)
  - Pure-Python binary AXML (`AndroidManifest.xml`) parser + plain XML fallback
  - Zero-dependency DEX/ARSC/assets string, class descriptor, URL, and API-path extraction
  - Optional `jadx` decompilation when installed on the host
"""
from __future__ import annotations

import json
import re
import struct
import subprocess
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import doctor
from .store import atomic_write_json

URL_RE = re.compile(r"https?://[a-zA-Z0-9._-]+(?::\d{1,5})?(?:/[a-zA-Z0-9._~:/?#\[\]{}@!$&'()*+,;=%-]*)?")
API_PATH_RE = re.compile(
    r"(?:^|[\"'(\s])(/(?:api|rest|rpc|backend|service|app|v[0-9]+|graphql|oauth|auth|token|session|mobile|internal|admin|"
    r"users?|customers?|orders?|accounts?|payments?|tenants?|webhooks?|loyalty|points|rewards?|"
    r"vouchers?|promos?|checkout|cart|wallet|returns?|bookings?|tickets?|invoices?|kyc|"
    r"subscriptions?|settings?|messages?|chat|uploads?|files?|scanandgo|post-order[a-z0-9_-]*|[a-z0-9_-]*-bff)/[a-zA-Z0-9._/{}:-]+)"
)
PARAM_PATH_RE = re.compile(
    r"(?:^|[\"'(\s])(/[a-zA-Z0-9_-]{2,}/(?:\{[a-zA-Z0-9_]+\}|:[a-zA-Z0-9_]+)(?:/[a-zA-Z0-9._/{}:-]+)?)"
)
IGNORED_STATIC_PATH_RE = re.compile(
    r"(?i)(?:\.(?:png|jpe?g|gif|svg|webp|ico|ttf|otf|woff2?|css|html|xml|so|dex|jar|apk|class)$|"
    r"^/(?:META-INF|res|lib|assets|kotlin|kotlinx|androidx|android|java|javax)/)"
)
DEX_CLASS_RE = re.compile(rb"L([a-zA-Z0-9_]+(?:/[a-zA-Z0-9_$]+)+);")
PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{6,512}")

IGNORED_URL_HOSTS = {
    "schemas.android.com",
    "www.w3.org",
    "ns.adobe.com",
    "xmlpull.org",
    "purl.org",
    "creativecommons.org",
    "www.apache.org",
    "apache.org",
}

SDK_SIGNATURES: dict[str, tuple[str, ...]] = {
    "firebase": ("firebaseio.com", "firebaseapp.com", "googleapis.com/identitytoolkit", "com.google.firebase"),
    "aws_cognito": ("cognito-idp.", "cognito-identity.", "amazonaws.com", "com.amazonaws.mobile"),
    "oauth_oidc": ("/.well-known/openid-configuration", "/oauth/token", "/oauth2/token", "net.openid.appauth"),
    "stripe": ("api.stripe.com", "com.stripe.android"),
    "auth0": (".auth0.com", "com.auth0.android"),
    "supabase": (".supabase.co", "io.github.jan.supabase"),
    "appsflyer": ("appsflyer.com", "com.appsflyer"),
    "branch_io": ("api2.branch.io", "io.branch.referral"),
    "sentry": ("sentry.io", "io.sentry"),
    "retrofit_okhttp": ("retrofit2.", "okhttp3."),
    "graphql": ("/graphql", "com.apollographql"),
    "grpc": ("io.grpc.",),
}

AUTH_HINT_KEYWORDS = (
    "authorization",
    "bearer ",
    "x-api-key",
    "x-auth-token",
    "x-device-id",
    "x-app-attest",
    "x-client-id",
    "refresh_token",
    "id_token",
    "access_token",
    "jwt",
    "oauth",
    "tenant_id",
    "organization_id",
    "account_id",
    "user_id",
)


def _decode_axml_string_pool(data: bytes, offset: int, size: int) -> list[str]:
    """Decode Android binary XML string pool chunk (UTF-8 and UTF-16LE)."""
    if offset + 28 > len(data):
        return []
    string_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from("<IIIII", data, offset + 8)
    is_utf8 = bool(flags & (1 << 8))
    offsets_pos = offset + 28
    pool_base = offset + strings_start
    strings: list[str] = []
    for i in range(string_count):
        if offsets_pos + (i + 1) * 4 > offset + size:
            break
        rel = struct.unpack_from("<I", data, offsets_pos + i * 4)[0]
        pos = pool_base + rel
        if pos >= offset + size:
            strings.append("")
            continue
        if is_utf8:
            # Two length prefixes (char len, byte len), each 1 or 2 bytes.
            for _ in range(2):
                if pos >= len(data):
                    break
                b = data[pos]
                pos += 2 if (b & 0x80) else 1
            end = data.find(b"\x00", pos, min(len(data), offset + size))
            if end == -1:
                strings.append("")
            else:
                strings.append(data[pos:end].decode("utf-8", errors="replace"))
        else:
            if pos + 2 > len(data):
                strings.append("")
                continue
            length = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            if length & 0x8000:
                if pos + 2 > len(data):
                    strings.append("")
                    continue
                low = struct.unpack_from("<H", data, pos)[0]
                length = ((length & 0x7FFF) << 16) | low
                pos += 2
            byte_len = length * 2
            strings.append(data[pos:pos + byte_len].decode("utf-16le", errors="replace"))
    return strings


def parse_android_manifest(raw: bytes) -> dict[str, Any]:
    """Parse AndroidManifest.xml whether binary AXML or plain UTF-8 XML."""
    result: dict[str, Any] = {
        "package": "",
        "version_name": "",
        "version_code": "",
        "permissions": [],
        "components": [],
        "deeplinks": [],
        "debuggable": False,
        "uses_cleartext": False,
        "network_security_config": False,
        "webview_hints": [],
    }
    if not raw:
        return result

    # Plain XML path (e.g. decoded manifest or lightweight test fixtures)
    if raw.lstrip().startswith(b"<"):
        try:
            root = ET.fromstring(raw.decode("utf-8", errors="replace"))
            return _extract_manifest_from_etree(root, result)
        except ET.ParseError:
            return result

    # Binary AXML path (chunk header type 0x0003)
    if len(raw) < 8 or struct.unpack_from("<H", raw, 0)[0] != 0x0003:
        return result

    strings: list[str] = []
    pos = 8
    comp_stack: list[dict[str, Any]] = []
    in_intent_filter = False
    cur_schemes: list[str] = []
    cur_hosts: list[str] = []
    cur_paths: list[str] = []

    def _s(idx: int) -> str:
        return strings[idx] if 0 <= idx < len(strings) else ""

    while pos + 8 <= len(raw):
        chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", raw, pos)
        if chunk_size < 8 or pos + chunk_size > len(raw):
            break

        if chunk_type == 0x0001:  # RES_STRING_POOL_TYPE
            strings = _decode_axml_string_pool(raw, pos, chunk_size)
        elif chunk_type == 0x0102:  # RES_XML_START_ELEMENT_TYPE
            if pos + 36 <= len(raw):
                _line, _comment, _ns, name_idx, _attr_start, attr_size, attr_count = struct.unpack_from(
                    "<IIIIHHH", raw, pos + 8
                )
                tag = _s(name_idx)
                attrs: dict[str, Any] = {}
                apos = pos + 36
                step = max(20, attr_size)
                for _ in range(attr_count):
                    if apos + 20 > pos + chunk_size:
                        break
                    _ans, aname_idx, araw_idx, _asize, _azero, atype, adata = struct.unpack_from(
                        "<IIIHBBI", raw, apos
                    )
                    aname = _s(aname_idx)
                    if atype == 0x03:  # string
                        aval: Any = _s(adata)
                    elif atype == 0x12:  # bool
                        aval = bool(adata)
                    elif atype in (0x10, 0x11):  # int
                        aval = int(adata)
                    elif araw_idx != 0xFFFFFFFF:
                        aval = _s(araw_idx)
                    else:
                        aval = adata
                    attrs[aname] = aval
                    apos += step

                if tag == "manifest":
                    result["package"] = str(attrs.get("package") or "")
                    result["version_name"] = str(attrs.get("versionName") or "")
                    result["version_code"] = str(attrs.get("versionCode") or "")
                elif tag == "application":
                    result["debuggable"] = bool(attrs.get("debuggable", False))
                    result["uses_cleartext"] = bool(attrs.get("usesCleartextTraffic", False))
                    if "networkSecurityConfig" in attrs:
                        result["network_security_config"] = True
                elif tag == "uses-permission":
                    pname = str(attrs.get("name") or "")
                    if pname and pname not in result["permissions"]:
                        result["permissions"].append(pname)
                elif tag in ("activity", "activity-alias", "service", "receiver", "provider"):
                    cname = str(attrs.get("name") or "")
                    if cname.startswith(".") and result["package"]:
                        cname = result["package"] + cname
                    comp = {
                        "type": tag,
                        "name": cname,
                        "exported": attrs.get("exported"),
                        "permission": str(attrs.get("permission") or ""),
                        "authorities": str(attrs.get("authorities") or ""),
                        "has_intent_filter": False,
                        "deeplinks": [],
                    }
                    comp_stack.append(comp)
                    result["components"].append(comp)
                    if "webview" in cname.lower():
                        result["webview_hints"].append(cname)
                elif tag == "intent-filter" and comp_stack:
                    in_intent_filter = True
                    comp_stack[-1]["has_intent_filter"] = True
                    cur_schemes, cur_hosts, cur_paths = [], [], []
                elif tag == "data" and in_intent_filter:
                    if attrs.get("scheme"):
                        cur_schemes.append(str(attrs["scheme"]))
                    if attrs.get("host"):
                        cur_hosts.append(str(attrs["host"]))
                    for pk in ("path", "pathPrefix", "pathPattern"):
                        if attrs.get(pk):
                            cur_paths.append(str(attrs[pk]))
        elif chunk_type == 0x0103:  # RES_XML_END_ELEMENT_TYPE
            if pos + 24 <= len(raw):
                _line, _comment, _ns, name_idx = struct.unpack_from("<IIII", raw, pos + 8)
                tag = _s(name_idx)
                if tag == "intent-filter" and in_intent_filter:
                    in_intent_filter = False
                    for sch in cur_schemes:
                        hosts = cur_hosts or [""]
                        paths_list = cur_paths or [""]
                        for h in hosts:
                            for p in paths_list:
                                uri = f"{sch}://{h}{p}"
                                if comp_stack:
                                    comp_stack[-1]["deeplinks"].append(uri)
                                if uri not in result["deeplinks"]:
                                    result["deeplinks"].append(uri)
                elif tag in ("activity", "activity-alias", "service", "receiver", "provider") and comp_stack:
                    comp_stack.pop()

        pos += chunk_size

    # Finalize implicit exported flag (Android <12 rule: intent-filter implies exported unless explicit False)
    for comp in result["components"]:
        if comp["exported"] is None:
            comp["exported"] = bool(comp["has_intent_filter"])
    result["permissions"].sort()
    result["deeplinks"].sort()
    return result


def _extract_manifest_from_etree(root: ET.Element, result: dict[str, Any]) -> dict[str, Any]:
    def _attr(elem: ET.Element, name: str, default: Any = "") -> Any:
        for k, v in elem.attrib.items():
            if k == name or k.endswith("}" + name):
                return v
        return default

    result["package"] = str(_attr(root, "package", ""))
    result["version_name"] = str(_attr(root, "versionName", ""))
    result["version_code"] = str(_attr(root, "versionCode", ""))

    for perm in root.findall("uses-permission"):
        pname = str(_attr(perm, "name", ""))
        if pname and pname not in result["permissions"]:
            result["permissions"].append(pname)

    app = root.find("application")
    if app is not None:
        result["debuggable"] = str(_attr(app, "debuggable", "false")).lower() == "true"
        result["uses_cleartext"] = str(_attr(app, "usesCleartextTraffic", "false")).lower() == "true"
        result["network_security_config"] = bool(_attr(app, "networkSecurityConfig", ""))
        for tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for elem in app.findall(tag):
                cname = str(_attr(elem, "name", ""))
                if cname.startswith(".") and result["package"]:
                    cname = result["package"] + cname
                exp_raw = _attr(elem, "exported", None)
                exp = None if exp_raw is None else str(exp_raw).lower() == "true"
                deeplinks: list[str] = []
                has_if = False
                for iflt in elem.findall("intent-filter"):
                    has_if = True
                    schemes, hosts, pths = [], [], []
                    for d in iflt.findall("data"):
                        if _attr(d, "scheme"):
                            schemes.append(str(_attr(d, "scheme")))
                        if _attr(d, "host"):
                            hosts.append(str(_attr(d, "host")))
                        for pk in ("path", "pathPrefix", "pathPattern"):
                            if _attr(d, pk):
                                pths.append(str(_attr(d, pk)))
                    for s in schemes:
                        for h in (hosts or [""]):
                            for p in (pths or [""]):
                                uri = f"{s}://{h}{p}"
                                deeplinks.append(uri)
                                if uri not in result["deeplinks"]:
                                    result["deeplinks"].append(uri)
                if exp is None:
                    exp = has_if
                comp = {
                    "type": tag,
                    "name": cname,
                    "exported": exp,
                    "permission": str(_attr(elem, "permission", "")),
                    "authorities": str(_attr(elem, "authorities", "")),
                    "has_intent_filter": has_if,
                    "deeplinks": deeplinks,
                }
                result["components"].append(comp)
                if "webview" in cname.lower():
                    result["webview_hints"].append(cname)
    result["permissions"].sort()
    result["deeplinks"].sort()
    return result


def _discover_apk_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    if target.is_dir():
        apks = sorted(target.glob("*.apk"))
        if apks:
            # Ensure base.apk is first if present
            apks.sort(key=lambda p: (0 if p.name.lower() == "base.apk" else 1, p.name.lower()))
            return apks
    raise FileNotFoundError(f"tidak ditemukan file .apk pada {target}")


def _scan_apk_bytes(apk_path: Path, native_out_dir: Path | None = None) -> dict[str, Any]:
    """Extract manifest, framework, DEX classes, Flutter libapp.so / RN bundle strings, URLs, and API paths."""
    manifest: dict[str, Any] = {}
    classes: set[str] = set()
    urls: set[str] = set()
    api_paths: set[str] = set()
    auth_hints: set[str] = set()
    sdks: set[str] = set()
    webview_classes: set[str] = set()
    framework = "native_java_kotlin"
    native_artifacts: dict[str, str] = {}

    with zipfile.ZipFile(apk_path, "r") as zf:
        names = zf.namelist()
        lower_names = [n.lower() for n in names]
        if "AndroidManifest.xml" in names:
            manifest = parse_android_manifest(zf.read("AndroidManifest.xml"))

        # Detect framework (Flutter AOT vs React Native vs Native Java/Kotlin)
        flutter_libs = [n for n in names if n.lower().endswith("/libapp.so") and n.lower().startswith("lib/")]
        has_flutter = bool(flutter_libs) or any(n.endswith("/libflutter.so") for n in lower_names)
        has_rn = any(n == "assets/index.android.bundle" or n.endswith("/libreactnativejni.so") for n in lower_names)
        if has_flutter:
            framework = "flutter"
        elif has_rn:
            framework = "react_native"

        # Prefer arm64-v8a libapp.so so we don't scan duplicate ABIs
        selected_flutter_lib: str | None = None
        if flutter_libs:
            flutter_libs.sort(key=lambda n: (0 if "arm64-v8a" in n.lower() else 1, n.lower()))
            selected_flutter_lib = flutter_libs[0]

        def _extract_strings_into_sets(blob: bytes, collect_raw: list[str] | None = None) -> None:
            for m in PRINTABLE_RE.finditer(blob):
                s = m.group(0).decode("ascii", errors="ignore")
                if collect_raw is not None:
                    collect_raw.append(s)
                sl = s.lower()

                if "http://" in sl or "https://" in sl:
                    for um in URL_RE.finditer(s):
                        u = um.group(0).rstrip(".,;:'\")]<>")
                        if u.endswith("}") and u.count("}") > u.count("{"):
                            u = u.rstrip("}")
                        host = (urlparse(u).hostname or "").lower()
                        if host and host not in IGNORED_URL_HOSTS and "." in host:
                            urls.add(u)

                if "/" in s and len(s) <= 220:
                    for pat in (API_PATH_RE, PARAM_PATH_RE):
                        for pm in pat.finditer(s):
                            p = pm.group(1).rstrip(".,;:'\")]<>")
                            if p.endswith("}") and p.count("}") > p.count("{"):
                                p = p.rstrip("}")
                            if len(p) >= 4 and not IGNORED_STATIC_PATH_RE.search(p):
                                api_paths.add(p)

                for kw in AUTH_HINT_KEYWORDS:
                    if kw in sl:
                        auth_hints.add(kw)

                for sdk_name, needles in SDK_SIGNATURES.items():
                    if any(n in sl for n in needles):
                        sdks.add(sdk_name)

        for name in names:
            lower = name.lower()
            is_dex = lower.endswith(".dex")
            is_text_res = lower.startswith(("assets/", "res/raw/", "res/xml/")) or lower in (
                "resources.arsc",
                "assets/config.json",
            )
            if not (is_dex or is_text_res):
                continue
            try:
                blob = zf.read(name)
            except (KeyError, zipfile.BadZipFile):
                continue

            if is_dex:
                for m in DEX_CLASS_RE.finditer(blob):
                    cls_name = m.group(1).decode("ascii", errors="ignore").replace("/", ".")
                    if cls_name and not cls_name.startswith(("java.", "javax.", "android.", "kotlin.", "kotlinx.", "dalvik.")):
                        classes.add(cls_name)
                        if "webview" in cls_name.lower():
                            webview_classes.add(cls_name)

            _extract_strings_into_sets(blob)

        # Auto-extract Flutter AOT libapp.so strings, URLs, and API paths
        if selected_flutter_lib:
            try:
                fl_blob = zf.read(selected_flutter_lib)
                fl_strings: list[str] = []
                before_urls = set(urls)
                before_paths = set(api_paths)
                _extract_strings_into_sets(fl_blob, collect_raw=fl_strings)
                if native_out_dir is not None:
                    native_out_dir.mkdir(parents=True, exist_ok=True)
                    str_file = native_out_dir / "libapp_strings.txt"
                    url_file = native_out_dir / "libapp_urls.txt"
                    path_file = native_out_dir / "libapp_paths.txt"
                    str_file.write_text("\n".join(fl_strings) + "\n", encoding="utf-8")
                    url_file.write_text("\n".join(sorted(urls - before_urls)) + "\n", encoding="utf-8")
                    path_file.write_text("\n".join(sorted(api_paths - before_paths)) + "\n", encoding="utf-8")
                    native_artifacts = {
                        "flutter_lib": selected_flutter_lib,
                        "libapp_strings": str(str_file),
                        "libapp_urls": str(url_file),
                        "libapp_paths": str(path_file),
                    }
            except (KeyError, zipfile.BadZipFile, OSError):
                pass

    return {
        "manifest": manifest,
        "framework": framework,
        "native_artifacts": native_artifacts,
        "classes": sorted(classes)[:4000],
        "urls": sorted(urls)[:2500],
        "api_paths": sorted(api_paths)[:1500],
        "auth_hints": sorted(auth_hints),
        "third_party_sdks": sorted(sdks),
        "webview_classes": sorted(webview_classes)[:200],
    }


def _optional_jadx_decompile(base_apk: Path, out_dir: Path) -> tuple[str | None, int, int | None]:
    """Decompile with jadx if installed; accepts partial output (rc=1) whenever `.java` files exist.

    Returns (sources_dir_or_none, java_file_count, jadx_returncode).
    """
    src_dir = out_dir / "jadx_src"
    sources_dir = src_dir / "sources"
    if sources_dir.is_dir():
        existing = sum(1 for _ in sources_dir.rglob("*.java"))
        if existing > 0:
            return str(sources_dir), existing, 0

    jadx = doctor.find_sdk_binary("jadx")
    if not jadx:
        return None, 0, None
    try:
        proc = subprocess.run(
            [jadx, "-d", str(src_dir), "--no-res", "--threads-count", "2", str(base_apk)],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=240,
            encoding="utf-8",
            errors="replace",
        )
        rc = int(proc.returncode)
    except (OSError, subprocess.SubprocessError):
        return None, 0, -1

    if sources_dir.is_dir():
        java_count = sum(1 for _ in sources_dir.rglob("*.java"))
        if java_count > 0:
            return str(sources_dir), java_count, rc
    return None, 0, rc


def index_apk_target(target: Path, out_dir: Path, run_jadx: bool = True) -> dict[str, Any]:
    """Index a single APK or Split-APK folder into `<out_dir>/index.json`."""
    target = Path(target).resolve()
    out_dir = Path(out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    apk_files = _discover_apk_files(target)

    merged: dict[str, Any] = {
        "source": str(target),
        "apk_files": [str(p) for p in apk_files],
        "package": "",
        "version_name": "",
        "version_code": "",
        "framework": "native_java_kotlin",
        "native_artifacts": {},
        "debuggable": False,
        "uses_cleartext": False,
        "network_security_config": False,
        "permissions": [],
        "components": [],
        "deeplinks": [],
        "classes": [],
        "urls": [],
        "api_paths": [],
        "auth_hints": [],
        "third_party_sdks": [],
        "webview_hints": [],
        "jadx_sources_dir": None,
        "jadx_java_count": 0,
        "jadx_returncode": None,
    }

    perm_set: set[str] = set()
    dl_set: set[str] = set()
    cls_set: set[str] = set()
    url_set: set[str] = set()
    path_set: set[str] = set()
    auth_set: set[str] = set()
    sdk_set: set[str] = set()
    wv_set: set[str] = set()
    seen_comp: set[tuple[str, str]] = set()

    native_dir = out_dir / "native"
    for apk in apk_files:
        part = _scan_apk_bytes(apk, native_out_dir=native_dir)
        if part.get("framework") and part["framework"] != "native_java_kotlin":
            merged["framework"] = part["framework"]
        if part.get("native_artifacts"):
            merged["native_artifacts"].update(part["native_artifacts"])
        mf = part["manifest"]
        if mf:
            if not merged["package"] and mf.get("package"):
                merged["package"] = mf["package"]
            if not merged["version_name"] and mf.get("version_name"):
                merged["version_name"] = mf["version_name"]
            if not merged["version_code"] and mf.get("version_code"):
                merged["version_code"] = mf["version_code"]
            merged["debuggable"] = merged["debuggable"] or bool(mf.get("debuggable"))
            merged["uses_cleartext"] = merged["uses_cleartext"] or bool(mf.get("uses_cleartext"))
            merged["network_security_config"] = merged["network_security_config"] or bool(mf.get("network_security_config"))
            perm_set.update(mf.get("permissions") or [])
            dl_set.update(mf.get("deeplinks") or [])
            wv_set.update(mf.get("webview_hints") or [])
            for comp in mf.get("components") or []:
                key = (comp.get("type", ""), comp.get("name", ""))
                if key not in seen_comp:
                    seen_comp.add(key)
                    merged["components"].append(comp)

        cls_set.update(part["classes"])
        url_set.update(part["urls"])
        path_set.update(part["api_paths"])
        auth_set.update(part["auth_hints"])
        sdk_set.update(part["third_party_sdks"])
        wv_set.update(part["webview_classes"])

    merged["permissions"] = sorted(perm_set)
    merged["deeplinks"] = sorted(dl_set)
    merged["classes"] = sorted(cls_set)[:5000]
    merged["urls"] = sorted(url_set)[:2500]
    merged["api_paths"] = sorted(path_set)[:1500]
    merged["auth_hints"] = sorted(auth_set)
    merged["third_party_sdks"] = sorted(sdk_set)
    merged["webview_hints"] = sorted(wv_set)[:200]

    if run_jadx and apk_files:
        jdir, jcount, jrc = _optional_jadx_decompile(apk_files[0], out_dir)
        merged["jadx_sources_dir"] = jdir
        merged["jadx_java_count"] = jcount
        merged["jadx_returncode"] = jrc

    atomic_write_json(out_dir / "index.json", merged)
    return merged


def index_with_auto_delta(
    target: Path,
    current_dir: Path,
    previous_dir: Path,
    delta_file: Path,
    *,
    run_jadx: bool = True,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Index APK into `current_dir`; if an older versionCode exists, archive to `previous_dir` and compute delta."""
    from . import apk_delta
    import shutil

    prev_index: dict[str, Any] | None = None
    cur_index_file = current_dir / "index.json"
    if cur_index_file.is_file():
        try:
            existing = json.loads(cur_index_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            existing = None
        if isinstance(existing, dict) and existing.get("package"):
            prev_index = existing

    # Peek target manifest version before replacing current_dir
    tmp_dir = current_dir.parent / "_staging_index"
    if tmp_dir.exists():
        shutil.rmtree(tmp_dir, ignore_errors=True)
    new_index = index_apk_target(target, tmp_dir, run_jadx=run_jadx)

    delta: dict[str, Any] | None = None
    if prev_index is not None:
        old_vc = str(prev_index.get("version_code") or "")
        new_vc = str(new_index.get("version_code") or "")
        old_vn = str(prev_index.get("version_name") or "")
        new_vn = str(new_index.get("version_name") or "")
        is_newer = (old_vc != new_vc) or (old_vn != new_vn) or (prev_index.get("source") != new_index.get("source"))
        if is_newer:
            if previous_dir.exists():
                shutil.rmtree(previous_dir, ignore_errors=True)
            shutil.move(str(current_dir), str(previous_dir))
            delta = apk_delta.compute_delta(prev_index, new_index, delta_file)
        else:
            shutil.rmtree(current_dir, ignore_errors=True)
    elif current_dir.exists():
        shutil.rmtree(current_dir, ignore_errors=True)

    shutil.move(str(tmp_dir), str(current_dir))
    return new_index, delta
