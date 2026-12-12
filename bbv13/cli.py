"""Command-line entry point for BB V13 Android.

Primary operator entry:
    bb android -omp [--project SLUG] [--apk PATH] [--apk-old PATH] [--resume]
                    [--preset balanced|free-fast|single] [--max-time 60m] [--dry-run]

Diagnostics:
    bb doctor [--no-catalog] [--json]

Internal subcommands (called by omp_ext/bbv13.ts slash commands & OMP agents):
    bb internal models [query...]
    bb internal roles [--project SLUG] [role=query ... | preset NAME]
    bb internal assign [--project SLUG] [workers=N | attempts=N | tracks=a,b | independent=true|false]
    bb internal scope [--project SLUG] [show | init ... | allow-origin URL | deny-origin URL]
    bb internal status [--project SLUG]
    bb internal index --project SLUG --apk PATH [--previous]
    bb internal delta --project SLUG --old PATH --new PATH
    bb internal seams --project SLUG
    bb internal chains --project SLUG [--seed]
    bb internal traffic --project SLUG --har PATH
    bb internal explore --project SLUG [--max-surfaces N] [--max-turns N] [--live]
    bb internal verify --project SLUG --hypothesis HID [--spec PATH]
    bb internal report --project SLUG [--hypothesis HID]
    bb internal orchestrate --project SLUG [--max-steps N] [--resume]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import config as cfg_mod
from . import discovery, doctor, launcher, paths


def _print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, ensure_ascii=False))


def _resolve_project(explicit: str, cfg: cfg_mod.V13Config | None = None) -> str:
    slug = (explicit or "").strip()
    if not slug and cfg is not None:
        slug = (cfg.default_project or "").strip()
    if not slug:
        raise ValueError("belum ada proyek aktif; berikan `--project <slug>` atau jalankan `bb android -omp --project <slug>`")
    return paths.validate_slug(slug)


def _cmd_android(argv: list[str]) -> int:
    # Support convenient single-dash flags (`-omp`, `-resume`, `-headless`) as well as `--...`.
    alias_map = {"-omp": "--omp", "-resume": "--resume", "-headless": "--headless"}
    normalized = [alias_map.get(tok, tok) for tok in argv]
    ap = argparse.ArgumentParser(prog="bb android", description="BB V13 Android launcher")
    ap.add_argument("--omp", action="store_true", help="Buka sesi terminal OMP interaktif")
    ap.add_argument("--headless", action="store_true", help="Jalankan loop otonom tanpa TUI OMP")
    ap.add_argument("--project", default="", help="Slug proyek engagement (contoh: target-app)")
    ap.add_argument("--apk", default="", help="Path APK atau folder Split APKs saat ini")
    ap.add_argument("--apk-old", default="", help="Path APK versi sebelumnya untuk delta")
    ap.add_argument("--resume", action="store_true", help="Lanjutkan sesi OMP & checkpoint terakhir")
    ap.add_argument("--preset", choices=("balanced", "free-fast", "single"), default="balanced")
    ap.add_argument("--max-time", default="", help="Batas waktu sesi OMP (mis. 90m)")
    ap.add_argument("--max-steps", type=int, default=20, help="Batas langkah pada mode --headless")
    ap.add_argument("--explore", action="store_true", help="Jalankan Fase-1 Reactive Explore sebelum Prove pada mode --headless")
    ap.add_argument("--live", action="store_true", help="Gunakan model LLM OMP untuk Explore/Skeptic pada mode --headless")
    ap.add_argument("--max-surfaces", type=int, default=20, help="Maksimum endpoint permukaan yang dieksplorasi")
    ap.add_argument("--max-turns", type=int, default=8, help="Maksimum giliran reaktif per permukaan saat Explore")
    ap.add_argument("--min-cvss", type=float, default=0.0, help="Filter opsional CVSS minimum (default: 0.0 = bebaskan semua temuan in-scope)")
    ap.add_argument("--max-llm-calls", type=int, default=None, help="Batas opsional total panggilan LLM (default: tanpa batas)")
    ap.add_argument("--pick-models", action="store_true", help="Tampilkan pemilih model interaktif saat start")
    ap.add_argument("--no-pick", action="store_true", help="Lewati prompt pilih model saat start")
    ap.add_argument("--orchestrator", default="", help="Override model Orchestrator saat start")
    ap.add_argument("--hunter", default="", help="Override model Hunter (analyst/explore) saat start")
    ap.add_argument("--judge", default="", help="Override model Judge (skeptic) saat start")
    ap.add_argument("--verifier", default="", help="Override model Verifier saat start")
    ap.add_argument("--collector", default="", help="Override model Collector saat start")
    ap.add_argument("--workspace", default="", help="Override root workspace")
    ap.add_argument("--dry-run", action="store_true", help="Cetak rencana peluncuran OMP tanpa mengeksekusi")
    args = ap.parse_args(normalized)

    if args.resume and not args.omp and not args.headless:
        args.omp = True
    if not args.omp and not args.headless:
        ap.error("gunakan `bb android -omp` (interaktif) atau `bb android --headless --project <slug>`")

    ws = Path(args.workspace).expanduser().resolve() if args.workspace else paths.workspace_root()
    project = paths.validate_slug(args.project) if args.project else ""

    if args.headless:
        from . import explorer, orchestrator, report as report_mod, scope as scope_mod, store as store_mod

        cfg = cfg_mod.load_config() or cfg_mod.V13Config()
        slug = _resolve_project(project, cfg)
        ep = paths.EngagementPaths(ws, slug)
        pol = scope_mod.load_scope(ep.scope_file)
        if pol is None:
            raise ValueError(f"scope belum diinisialisasi di {ep.scope_file}")
        st = store_mod.EngagementStore(ep)
        explore_res = None
        if args.explore:
            explore_res = explorer.run_explore_loop(
                st,
                pol,
                cfg,
                max_surfaces=args.max_surfaces,
                max_turns=args.max_turns,
                use_llm=args.live,
                min_cvss=args.min_cvss,
                max_llm_calls=args.max_llm_calls,
            )
        loop_res = orchestrator.run_autonomous_loop(
            st,
            pol,
            cfg,
            max_steps=args.max_steps,
            resume=args.resume,
            use_llm_skeptic=args.live,
        )
        rep_res = report_mod.generate_reports(
            st,
            require_independent_skeptic=cfg.assignment.require_independent_skeptic,
        )
        payload: dict[str, Any] = {"orchestrator": loop_res, "reports": rep_res}
        if explore_res is not None:
            payload["explore"] = explore_res
        _print_json(payload)
        return 0

    role_overrides = {
        k: v for k, v in {
            "orchestrator": args.orchestrator,
            "hunter": args.hunter,
            "judge": args.judge,
            "verifier": args.verifier,
            "collector": args.collector,
        }.items() if v
    }
    pick_flag: bool | None = True if args.pick_models else (False if args.no_pick else None)
    info = launcher.launch_interactive(
        workspace=ws,
        project=project,
        apk=args.apk,
        apk_old=args.apk_old,
        resume=args.resume,
        preset=args.preset,
        max_time=args.max_time,
        dry_run=args.dry_run,
        pick_models=pick_flag,
        role_overrides=role_overrides or None,
    )
    if args.dry_run:
        _print_json(info)
        return 0
    return int(info.get("returncode", 0))


def _cmd_doctor(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="bb doctor", description="Cek kesiapan tooling BB V13 Android")
    ap.add_argument("--no-catalog", action="store_true", help="Lewati query live `omp models --json`")
    ap.add_argument("--json", action="store_true", help="Output JSON mentah")
    args = ap.parse_args(argv)

    result = doctor.run_doctor(
        config_path=paths.global_config_path(),
        check_omp_catalog=not args.no_catalog,
    )
    if args.json:
        _print_json(result)
        return 0 if result["ok"] else 1

    print("=== BB V13 Android Doctor ===")
    for item in result["checks"]:
        mark = "OK  " if item["ok"] else ("FAIL" if item["level"] == "required" else "MISS")
        print(f"  [{mark}] {item['check']:<15} ({item['level']:<11}) : {item['detail']}")
    print("\nCapabilities:")
    for cap, enabled in result["capabilities"].items():
        print(f"  - {cap:<28}: {'READY' if enabled else 'UNAVAILABLE'}")
    return 0 if result["ok"] else 1


def _sync_overlays(cfg: cfg_mod.V13Config, project: str = "") -> None:
    ws = paths.workspace_root()
    cfg_mod.sync_omp_overlay(cfg, ws / ".omp" / "config.yml")
    if project:
        ep = paths.EngagementPaths(ws, project)
        ep.ensure_dirs()
        cfg_mod.sync_omp_overlay(cfg, ep.omp_overlay_file)


def _internal_models(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="bb internal models")
    ap.add_argument("query", nargs="*", help="Filter substring opsional")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    models = discovery.catalog()
    query = " ".join(args.query).strip()
    matched = discovery.find(models, query, require_tools=False) if query else models
    if args.json:
        _print_json([m.to_dict() for m in matched])
        return 0
    if not matched:
        print(f"Tidak ada model cocok {query!r}.")
        return 1
    print(f"Model live OMP ({len(matched)}/{len(models)}):")
    for m in matched[:30]:
        ctx = f"{m.context:,}" if m.context else "?"
        tools = "tools" if m.tools_hint else "no-tools"
        print(f"  - {m.selector:<45} ctx={ctx:<9} [{tools}]")
    if len(matched) > 30:
        print(f"  ... ({len(matched) - 30} model lainnya; persempit filter)")
    return 0


def _internal_roles(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="bb internal roles")
    ap.add_argument("--project", default="")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("updates", nargs="*", help="role=query atau `preset <balanced|free-fast|single>`")
    args = ap.parse_args(argv)

    cfg, _ = launcher.ensure_config()
    project = paths.validate_slug(args.project) if args.project else cfg.default_project

    if args.updates:
        models = discovery.catalog()
        if args.updates[0] == "preset":
            if len(args.updates) < 2 or args.updates[1] not in ("balanced", "free-fast", "single"):
                raise ValueError("gunakan: preset <balanced|free-fast|single>")
            new_cfg = cfg_mod.build_default_from_catalog(models, preset=args.updates[1])
            cfg.roles = new_cfg.roles
        else:
            for item in args.updates:
                if "=" not in item:
                    raise ValueError(f"format tidak valid: {item!r} (gunakan role=query)")
                role, query = item.split("=", 1)
                cfg_mod.update_role_model(cfg, role, query, models)
            cfg.enforce_independent_skeptic(models)
        cfg_mod.save_config(cfg)
        _sync_overlays(cfg, project)

    warnings = cfg.validate()
    if args.json:
        _print_json({"roles": cfg.roles, "warnings": warnings, "config_path": str(paths.global_config_path())})
        return 0

    print(f"Konfigurasi role tersimpan ({paths.global_config_path()}):")
    print(f"  orchestrator  -> {cfg.roles.get('orchestrator', '-')}")
    print(f"  hunter        -> {cfg.roles.get('analyst', '-')}  (alias: analyst)")
    print(f"  verifier      -> {cfg.roles.get('verifier', '-')}")
    print(f"  judge         -> {cfg.roles.get('skeptic', '-')}  (alias: skeptic)")
    print(f"  collector     -> {cfg.roles.get('collector', '-')}")
    for w in warnings:
        print(f"  [WARN] {w}")
    return 0


def _internal_assign(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="bb internal assign")
    ap.add_argument("--project", default="")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("updates", nargs="*", help="workers=N | attempts=N | tracks=a,b | deprioritized=a,b | independent=true|false | role.<name>=text")
    args = ap.parse_args(argv)

    cfg, _ = launcher.ensure_config()
    project = paths.validate_slug(args.project) if args.project else cfg.default_project

    if args.updates:
        a = cfg.assignment
        for item in args.updates:
            if "=" not in item:
                raise ValueError(f"format tidak valid: {item!r} (gunakan key=value)")
            k, v = item.split("=", 1)
            key = k.strip().lower()
            val = v.strip()
            if key == "workers":
                a.max_parallel_workers = max(1, min(int(val), 8))
            elif key == "attempts":
                a.max_attempts_per_hypothesis = max(1, min(int(val), 12))
            elif key == "tracks":
                a.enabled_tracks = [t.strip() for t in val.split(",") if t.strip()]
            elif key == "deprioritized":
                a.deprioritized_classes = [t.strip() for t in val.split(",") if t.strip()]
            elif key == "independent":
                a.require_independent_skeptic = val.lower() in ("1", "true", "yes", "on")
            elif key.startswith("role."):
                rname = key.split(".", 1)[1]
                if rname not in cfg_mod.ROLES:
                    raise ValueError(f"role tidak dikenal: {rname!r}")
                a.role_responsibilities[rname] = val
            else:
                raise ValueError(f"parameter assign tidak dikenal: {key!r}")
        cfg_mod.save_config(cfg)
        _sync_overlays(cfg, project)

    if args.json:
        _print_json(cfg.assignment.to_dict())
        return 0
    a = cfg.assignment
    print("Pembagian tugas & prioritas BB V13:")
    print(f"  workers               : {a.max_parallel_workers}")
    print(f"  max_attempts/hipotesis: {a.max_attempts_per_hypothesis}")
    print(f"  independent_skeptic   : {a.require_independent_skeptic}")
    print(f"  enabled_tracks        : {', '.join(a.enabled_tracks)}")
    print(f"  deprioritized_classes : {', '.join(a.deprioritized_classes)}")
    for r in cfg_mod.ROLES:
        print(f"  role.{r:<13}: {a.role_responsibilities.get(r, '')}")
    return 0


def _internal_scope(argv: list[str]) -> int:
    from . import scope as scope_mod

    ap = argparse.ArgumentParser(prog="bb internal scope")
    ap.add_argument("--project", default="")
    ap.add_argument("action", nargs="?", default="show", choices=("show", "init", "allow-origin", "deny-origin", "allow-package"))
    ap.add_argument("value", nargs="?", default="")
    ap.add_argument("--origin", action="append", default=[])
    ap.add_argument("--package", action="append", default=[])
    ap.add_argument("--allow-private-lab", action="store_true")
    ap.add_argument("--no-redirects", action="store_true")
    ap.add_argument("--allow-in-scope-redirects", action="store_true")
    ap.add_argument("--max-race-concurrency", type=int, default=8)
    ap.add_argument("--max-requests", type=int, default=120)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    cfg = cfg_mod.load_config()
    slug = _resolve_project(args.project, cfg)
    ep = paths.EngagementPaths(paths.workspace_root(), slug)
    ep.ensure_dirs()

    if args.action == "init":
        origins = list(args.origin)
        if args.value:
            origins.append(args.value)
        pol = scope_mod.ScopePolicy(
            project=slug,
            in_scope_origins=origins,
            in_scope_packages=list(args.package),
            allow_private_lab=bool(args.allow_private_lab),
            allow_in_scope_redirects=(False if args.no_redirects else True),
            max_requests_per_hypothesis=max(10, int(args.max_requests or 120)),
            max_race_concurrency=max(2, min(int(args.max_race_concurrency or 8), 24)),
            accounts={
                "account_a": {"headers_env": {"Authorization": "BB_AUTH_A"}},
            },
        )
        scope_mod.save_scope(pol, ep.scope_file)
        scope_mod.write_accounts_env_template(pol, ep.accounts_template)
    else:
        pol = scope_mod.load_scope(ep.scope_file)
        if pol is None:
            print(f"Scope belum diinisialisasi di {ep.scope_file}. Jalankan `/bb-scope init --origin https://api.example.com`.")
            return 1
        if args.action == "allow-origin":
            if not args.value:
                raise ValueError("berikan origin, contoh: https://api.example.com")
            pol.authorize_origin(args.value)
            scope_mod.save_scope(pol, ep.scope_file)
        elif args.action == "deny-origin":
            if not args.value:
                raise ValueError("berikan origin untuk diblokir")
            pol.deny_origin(args.value)
            scope_mod.save_scope(pol, ep.scope_file)
        elif args.action == "allow-package":
            if not args.value:
                raise ValueError("berikan package Android, contoh: com.example.app")
            pol.authorize_package(args.value)
            scope_mod.save_scope(pol, ep.scope_file)

    if args.json:
        _print_json(pol.to_dict())
        return 0
    print(f"Scope proyek `{slug}` ({ep.scope_file}):")
    print(f"  in_scope_origins      : {', '.join(pol.in_scope_origins) or '(kosong)'}")
    print(f"  in_scope_packages     : {', '.join(pol.in_scope_packages) or '(kosong)'}")
    print(f"  third_party_observed  : {', '.join(pol.third_party_observed) or '(belum ada)'}")
    print(f"  denied_origins        : {', '.join(pol.denied_origins) or '(kosong)'}")
    print(f"  allow_private_lab     : {pol.allow_private_lab}")
    return 0


def _internal_status(argv: list[str]) -> int:
    from . import store as store_mod

    ap = argparse.ArgumentParser(prog="bb internal status")
    ap.add_argument("--project", default="")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    cfg = cfg_mod.load_config()
    slug = _resolve_project(args.project, cfg)
    ep = paths.EngagementPaths(paths.workspace_root(), slug)
    st = store_mod.EngagementStore(ep)
    summary = st.summary()
    if args.json:
        _print_json(summary)
        return 0
    print(f"Status proyek `{slug}` ({ep.base}):")
    print(f"  phase       : {summary['phase']}")
    print(f"  hypotheses  : {summary['counts']}")
    print(f"  reports     : {summary['reports']}")
    return 0


def _internal_index(argv: list[str]) -> int:
    from . import apk_index

    ap = argparse.ArgumentParser(prog="bb internal index")
    ap.add_argument("--project", required=True)
    ap.add_argument("--apk", required=True)
    ap.add_argument("--previous", action="store_true")
    ap.add_argument("--no-jadx", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    ep = paths.EngagementPaths(paths.workspace_root(), args.project)
    ep.ensure_dirs()
    delta = None
    if args.previous:
        res = apk_index.index_apk_target(Path(args.apk), ep.apk_previous_dir, run_jadx=not args.no_jadx)
    else:
        res, delta = apk_index.index_with_auto_delta(
            Path(args.apk),
            ep.apk_current_dir,
            ep.apk_previous_dir,
            ep.apk_delta_file,
            run_jadx=not args.no_jadx,
        )
    payload = {"index": res, "auto_delta": delta}
    if args.json:
        _print_json(payload)
    else:
        print(f"Indexed {res.get('package')} ({res.get('version_name')}) -> {ep.apk_previous_dir if args.previous else ep.apk_current_dir}")
        print(f"  apks={len(res.get('apk_files', []))} urls={len(res.get('urls', []))} classes={len(res.get('classes', []))}")
        if delta is not None:
            print(f"  auto-delta: {delta['old_version']} -> {delta['new_version']} (added_urls={len(delta['added_urls'])})")
    return 0


def _internal_delta(argv: list[str]) -> int:
    from . import apk_delta, apk_index

    ap = argparse.ArgumentParser(prog="bb internal delta")
    ap.add_argument("--project", required=True)
    ap.add_argument("--old", required=True)
    ap.add_argument("--new", required=True)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    ep = paths.EngagementPaths(paths.workspace_root(), args.project)
    ep.ensure_dirs()
    old_idx = apk_index.index_apk_target(Path(args.old), ep.apk_previous_dir)
    new_idx = apk_index.index_apk_target(Path(args.new), ep.apk_current_dir)
    delta = apk_delta.compute_delta(old_idx, new_idx, ep.apk_delta_file)
    if args.json:
        _print_json(delta)
    else:
        print(f"Delta {delta['old_version']} -> {delta['new_version']} disimpan ke {ep.apk_delta_file}")
        print(f"  added_urls={len(delta['added_urls'])} added_components={len(delta['added_components'])} added_classes={len(delta['added_classes'])}")
    return 0


def _internal_seams(argv: list[str]) -> int:
    from . import scope as scope_mod
    from . import seam_extract
    from . import store as store_mod

    ap = argparse.ArgumentParser(prog="bb internal seams")
    ap.add_argument("--project", required=True)
    ap.add_argument("--seed", action="store_true", help="Masukkan hipotesis terprioritas ke antrean store (tanpa sampah deprioritized)")
    ap.add_argument("--include-deprioritized", action="store_true", help="Opsional: ikut sertakan item deprioritized ke store")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    ep = paths.EngagementPaths(paths.workspace_root(), args.project)
    idx_file = ep.apk_current_dir / "index.json"
    if not idx_file.is_file():
        raise FileNotFoundError(f"belum ada index APK di {idx_file}; jalankan `bb internal index` dulu")
    index_data = json.loads(idx_file.read_text(encoding="utf-8"))
    delta_data = json.loads(ep.apk_delta_file.read_text(encoding="utf-8")) if ep.apk_delta_file.is_file() else None
    pol = scope_mod.load_scope(ep.scope_file)
    result = seam_extract.extract_seams(index_data, ep.apk_current_dir, scope_policy=pol, delta=delta_data)
    if pol is not None and result.get("third_party_hosts"):
        for origin in result["third_party_hosts"]:
            pol.record_third_party(origin)
        scope_mod.save_scope(pol, ep.scope_file)

    seeded: list[str] = []
    if args.seed:
        st = store_mod.EngagementStore(ep)
        existing_keys = {(h.get("endpoint", ""), h.get("title", "")) for h in st.list_hypotheses()}
        to_seed = list(result["prioritized_hypotheses"])
        if args.include_deprioritized:
            to_seed += list(result["deprioritized"])
        for item in to_seed:
            key = (item.get("endpoint", ""), item.get("title", ""))
            if key not in existing_keys:
                rec = st.add_hypothesis(item)
                seeded.append(rec["id"])
                existing_keys.add(key)
        result["seeded_ids"] = seeded

    if args.json:
        _print_json(result)
    else:
        print(f"Seams={len(result['seams'])} prioritized={len(result['prioritized_hypotheses'])} deprioritized={len(result['deprioritized'])}"
              + (f" seeded={len(seeded)}" if args.seed else ""))
    return 0


def _internal_chains(argv: list[str]) -> int:
    from . import android_chains, store as store_mod

    ap = argparse.ArgumentParser(prog="bb internal chains")
    ap.add_argument("--project", default="")
    ap.add_argument("--seed", action="store_true", help="Masukkan temuan rantai Android ke antrean hipotesis")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    cfg = cfg_mod.load_config()
    slug = _resolve_project(args.project, cfg)
    ep = paths.EngagementPaths(paths.workspace_root(), slug)
    idx_file = ep.apk_current_dir / "index.json"
    if not idx_file.is_file():
        raise FileNotFoundError(f"belum ada index APK di {idx_file}; jalankan `bb internal index` dulu")
    idx_data = json.loads(idx_file.read_text(encoding="utf-8"))
    contracts_data = json.loads(ep.contracts_file.read_text(encoding="utf-8")) if ep.contracts_file.is_file() else None
    out_file = ep.apk_current_dir / "android_chains.json"
    res = android_chains.extract_android_chains(idx_data, contracts_data=contracts_data, out_file=out_file)

    seeded: list[str] = []
    if args.seed:
        st = store_mod.EngagementStore(ep)
        existing_titles = {h.get("title", "") for h in st.list_hypotheses()}
        for item in res.get("hypotheses") or []:
            if item.get("title") not in existing_titles:
                rec = st.add_hypothesis(item)
                seeded.append(rec["id"])
                existing_titles.add(item.get("title", ""))
        res["seeded_ids"] = seeded

    if args.json:
        _print_json(res)
    else:
        print(f"Android Chains `{slug}` -> total={res['chain_count']}" + (f" seeded={len(seeded)}" if args.seed else ""))
        for c in res["chains"][:15]:
            print(f"  - [{c['chain_type']}] {c['title']} (prio={c['priority']})")
    return 0


def _internal_pause(argv: list[str]) -> int:
    from . import store as store_mod

    ap = argparse.ArgumentParser(prog="bb internal pause")
    ap.add_argument("--project", default="")
    ap.add_argument("--note", default="dijeda oleh operator")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    cfg = cfg_mod.load_config()
    slug = _resolve_project(args.project, cfg)
    ep = paths.EngagementPaths(paths.workspace_root(), slug)
    st = store_mod.EngagementStore(ep)
    recovered = st.recover_in_progress()
    state = st.set_phase("PAUSED", note=args.note)
    payload = {"project": slug, "phase": state["phase"], "recovered": recovered, "note": args.note}
    if args.json:
        _print_json(payload)
    else:
        print(f"Checkpoint proyek `{slug}` disimpan (phase=PAUSED, recovered={len(recovered)}). Lanjutkan via `bb android -omp --project {slug} --resume`.")
    return 0


def _internal_probe_models(argv: list[str]) -> int:
    import shutil
    import tempfile
    from . import llm

    ap = argparse.ArgumentParser(prog="bb internal probe-models")
    ap.add_argument("selectors", nargs="*", help="Model selector opsional; default: semua model role aktif")
    ap.add_argument("--timeout", type=int, default=35)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    if args.selectors:
        targets = list(dict.fromkeys(args.selectors))
    else:
        cfg, _ = launcher.ensure_config()
        targets = cfg.selectors()

    td = Path(tempfile.mkdtemp(prefix="bbv13-probe-"))
    results: list[dict[str, Any]] = []
    try:
        client = llm.OMPClient(td, timeout=args.timeout, retries=0)
        for sel in targets:
            run = client.ask_json(
                "probe",
                sel,
                'Return ONLY valid JSON: {"ok": true}. Do NOT invoke any tools.',
                'Respond with {"ok": true} and nothing else.',
                use_cache=False,
            )
            results.append({
                "model": sel,
                "ok": bool(run.items),
                "seconds": round(run.seconds, 2),
                "error": run.error[:180] if not run.items else "",
            })
    finally:
        shutil.rmtree(td, ignore_errors=True)

    if args.json:
        _print_json(results)
    else:
        print("Hasil probe live model OMP:")
        for r in results:
            mark = "OK  " if r["ok"] else "FAIL"
            detail = f"{r['seconds']}s" if r["ok"] else r["error"]
            print(f"  [{mark}] {r['model']:<45} : {detail}")
    return 0 if any(r["ok"] for r in results) else 1


def _internal_traffic(argv: list[str]) -> int:
    from . import scope as scope_mod
    from . import traffic

    ap = argparse.ArgumentParser(prog="bb internal traffic")
    ap.add_argument("--project", required=True)
    ap.add_argument("--har", required=True)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    ep = paths.EngagementPaths(paths.workspace_root(), args.project)
    ep.ensure_dirs()
    pol = scope_mod.load_scope(ep.scope_file)
    res = traffic.import_har(Path(args.har), ep.traffic_dir, scope_policy=pol)
    if args.json:
        _print_json(res)
    else:
        print(f"Imported HAR -> {ep.traffic_dir / 'endpoints_live.json'} (in_scope={res['in_scope_count']}, 3p={res['third_party_count']})")
    return 0


def _internal_verify(argv: list[str]) -> int:
    from . import scope as scope_mod
    from . import store as store_mod
    from . import verifier

    ap = argparse.ArgumentParser(prog="bb internal verify")
    ap.add_argument("--project", required=True)
    ap.add_argument("--hypothesis", required=True)
    ap.add_argument("--spec", default="")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    ep = paths.EngagementPaths(paths.workspace_root(), args.project)
    pol = scope_mod.load_scope(ep.scope_file)
    if pol is None:
        raise ValueError(f"scope belum ada di {ep.scope_file}")
    st = store_mod.EngagementStore(ep)
    spec = json.loads(Path(args.spec).read_text(encoding="utf-8")) if args.spec else None
    res = verifier.verify_hypothesis(st, pol, args.hypothesis, spec=spec)
    if args.json:
        _print_json(res)
    else:
        print(f"[{res['status']}] {args.hypothesis} -> {res.get('verdict')} (blockers={len(res.get('blockers', []))})")
    return 0


def _internal_report(argv: list[str]) -> int:
    from . import report as report_mod
    from . import store as store_mod

    ap = argparse.ArgumentParser(prog="bb internal report")
    ap.add_argument("--project", required=True)
    ap.add_argument("--hypothesis", default="")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    ep = paths.EngagementPaths(paths.workspace_root(), args.project)
    st = store_mod.EngagementStore(ep)
    written = report_mod.generate_reports(st, hid=args.hypothesis or None)
    if args.json:
        _print_json(written)
    else:
        for item in written:
            print(f"[{item['readiness']}] {item['hid']} -> {item['path']}")
    return 0


def _internal_orchestrate(argv: list[str]) -> int:
    from . import orchestrator, scope as scope_mod, store as store_mod

    ap = argparse.ArgumentParser(prog="bb internal orchestrate")
    ap.add_argument("--project", required=True)
    ap.add_argument("--max-steps", type=int, default=20)
    ap.add_argument("--resume", action="store_true")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    ep = paths.EngagementPaths(paths.workspace_root(), args.project)
    pol = scope_mod.load_scope(ep.scope_file)
    if pol is None:
        raise ValueError(f"scope belum ada di {ep.scope_file}")
    st = store_mod.EngagementStore(ep)
    cfg = cfg_mod.load_config() or cfg_mod.V13Config()
    res = orchestrator.run_autonomous_loop(
        st,
        pol,
        cfg,
        max_steps=args.max_steps,
        resume=args.resume,
        use_llm_skeptic=args.live,
    )
    if args.json:
        _print_json(res)
    else:
        print(f"Orchestrator selesai: processed={res['processed']} verified={res['verified']} normal={res['normal']} pruned={res['pruned']}")
    return 0


def _internal_explore(argv: list[str]) -> int:
    from . import explorer, scope as scope_mod, store as store_mod

    ap = argparse.ArgumentParser(prog="bb internal explore")
    ap.add_argument("--project", default="")
    ap.add_argument("--max-surfaces", type=int, default=20)
    ap.add_argument("--max-turns", type=int, default=8)
    ap.add_argument("--min-cvss", type=float, default=0.0)
    ap.add_argument("--max-llm-calls", type=int, default=None)
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    cfg = cfg_mod.load_config() or cfg_mod.V13Config()
    slug = _resolve_project(args.project, cfg)
    ep = paths.EngagementPaths(paths.workspace_root(), slug)
    pol = scope_mod.load_scope(ep.scope_file)
    if pol is None:
        raise ValueError(f"scope belum ada di {ep.scope_file}")
    st = store_mod.EngagementStore(ep)
    res = explorer.run_explore_loop(
        st,
        pol,
        cfg,
        max_surfaces=args.max_surfaces,
        max_turns=args.max_turns,
        use_llm=args.live,
        min_cvss=args.min_cvss,
        max_llm_calls=args.max_llm_calls,
    )
    if args.json:
        _print_json(res)
    else:
        print(
            f"Explore `{slug}` selesai: surfaces={res['surfaces_explored']} "
            f"promoted={len(res['promoted_hypotheses'])} suppressed_low={res['suppressed_low_impact']}"
        )
    return 0


def _internal_preflight(argv: list[str]) -> int:
    from . import preflight, scope as scope_mod

    ap = argparse.ArgumentParser(prog="bb internal preflight")
    ap.add_argument("--project", default="")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    cfg = cfg_mod.load_config()
    slug = _resolve_project(args.project, cfg)
    ep = paths.EngagementPaths(paths.workspace_root(), slug)
    pol = scope_mod.load_scope(ep.scope_file)
    if pol is None:
        raise ValueError(f"scope belum ada di {ep.scope_file}")

    probe_paths: list[str] = []
    if ep.contracts_file.is_file():
        try:
            cdata = json.loads(ep.contracts_file.read_text(encoding="utf-8"))
            probe_paths = [str(c.get("path_template") or "") for c in (cdata.get("contracts") or []) if "{" not in str(c.get("path_template") or "")]
        except (OSError, json.JSONDecodeError):
            pass

    res = preflight.run_preflight(
        pol,
        output_path=ep.preflight_file,
        audit_log=ep.audit_log_file,
        timeout=args.timeout,
        probe_paths=probe_paths,
    )
    if args.json:
        _print_json(res)
    else:
        print(f"=== Preflight `{slug}` -> {res['verdict']} ===")
        print(f"  {res['advice']}")
        for item in res["origins"]:
            print(f"  - [{item['state']:<13}] {item['origin']} (status={item.get('status')}) {item.get('detail', '')}")
        for acct, st in (res.get("accounts") or {}).items():
            mark = "READY" if st["ready"] else f"MISSING({','.join(st['missing_env'])})"
            print(f"  - account {acct:<10}: {mark}")
    return 0 if res["verdict"] in (preflight.STATUS_READY, preflight.STATUS_AUTH_MISSING) else 1


def _internal_contracts(argv: list[str]) -> int:
    from . import contracts, scope as scope_mod

    ap = argparse.ArgumentParser(prog="bb internal contracts")
    ap.add_argument("--project", required=True)
    ap.add_argument("--har", required=True)
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    ep = paths.EngagementPaths(paths.workspace_root(), args.project)
    ep.ensure_dirs()
    pol = scope_mod.load_scope(ep.scope_file)
    res = contracts.build_contracts_from_har(Path(args.har), ep.contracts_file, scope_policy=pol)
    if args.json:
        _print_json(res)
    else:
        print(
            f"Contracts -> {ep.contracts_file} "
            f"(in_scope={res['in_scope_contracts']}, flow_steps={len(res['chronological_flow'])}, skipped_oos={res['skipped_out_of_scope']})"
        )
    return 0


def _internal_skeptic(argv: list[str]) -> int:
    from . import llm, oracle, orchestrator, store as store_mod

    ap = argparse.ArgumentParser(prog="bb internal skeptic")
    ap.add_argument("--project", default="")
    ap.add_argument("--hypothesis", required=True)
    ap.add_argument("--live", action="store_true", help="Jalankan audit LLM independen dengan model role skeptic")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    cfg = cfg_mod.load_config() or cfg_mod.V13Config()
    slug = _resolve_project(args.project, cfg)
    ep = paths.EngagementPaths(paths.workspace_root(), slug)
    st = store_mod.EngagementStore(ep)
    hyp = st.load_hypothesis(args.hypothesis)
    if hyp is None:
        raise KeyError(f"hipotesis tidak ditemukan: {args.hypothesis}")

    verifier_m = cfg.roles.get("verifier", "")
    skeptic_m = cfg.roles.get("skeptic", "")
    if cfg.assignment.require_independent_skeptic and verifier_m and skeptic_m and verifier_m == skeptic_m:
        raise ValueError(
            f"INDEPENDENCE GATE VIOLATION: role skeptic ({skeptic_m}) sama dengan verifier ({verifier_m}); "
            "ubah via `bb internal roles skeptic=<model-lain>`"
        )

    if args.live:
        omp_client = llm.OMPClient(ep.cache_dir)
        review = orchestrator.omp_llm_skeptic(hyp, cfg, omp_client)
    else:
        review = orchestrator.default_deterministic_skeptic(hyp, cfg)

    hyp["skeptic_review"] = review
    hyp["blockers"] = oracle.blockers(hyp, require_independent_skeptic=cfg.assignment.require_independent_skeptic)
    st.save_hypothesis(hyp)
    payload = {"id": hyp["id"], "skeptic_review": review, "blockers": hyp["blockers"]}
    if args.json:
        _print_json(payload)
    else:
        print(
            f"[{review['decision']}] {hyp['id']} reviewer={review['reviewer_model']} "
            f"(independent={review['independent_model']}, blockers={len(hyp['blockers'])})"
        )
    return 0 if review["decision"] == "APPROVE" else 1


INTERNAL_HANDLERS = {
    "models": _internal_models,
    "roles": _internal_roles,
    "assign": _internal_assign,
    "scope": _internal_scope,
    "status": _internal_status,
    "index": _internal_index,
    "delta": _internal_delta,
    "seams": _internal_seams,
    "chains": _internal_chains,
    "traffic": _internal_traffic,
    "contracts": _internal_contracts,
    "preflight": _internal_preflight,
    "explore": _internal_explore,
    "verify": _internal_verify,
    "skeptic": _internal_skeptic,
    "report": _internal_report,
    "orchestrate": _internal_orchestrate,
    "pause": _internal_pause,
    "probe-models": _internal_probe_models,
}


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ("-h", "--help"):
        print(__doc__.strip())
        return 0
    cmd, rest = args[0], args[1:]
    try:
        if cmd == "android":
            return _cmd_android(rest)
        if cmd == "doctor":
            return _cmd_doctor(rest)
        if cmd == "internal":
            if not rest or rest[0] not in INTERNAL_HANDLERS:
                avail = ", ".join(sorted(INTERNAL_HANDLERS))
                print(f"subcommand internal tidak dikenal. Pilihan: {avail}", file=sys.stderr)
                return 2
            return INTERNAL_HANDLERS[rest[0]](rest[1:])
        print(f"perintah tidak dikenal: {cmd!r}. Gunakan `bb android -omp` atau `bb doctor`.", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"[bbv13 error] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
