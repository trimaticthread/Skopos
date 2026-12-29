"""Komut satırı arayüzü (argparse)."""

import argparse
import glob
import json
import os
import shlex
import sys

from . import utils
from .config import load_config, resolve_profile
from .module_base import REGISTRY
from .runner import discover_modules, run_scan, _ordered


def _parse_args(argv):
    parser = argparse.ArgumentParser(
        prog="skopos",
        description="Skopos — modüler, profil bazlı pentest/recon orkestratörü.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Örnekler:\n"
            "  python -m skopos -t 10.10.10.5 --profile aggressive\n"
            "  python -m skopos -t example.com -m nmap,subdomain,web\n"
            "  python -m skopos -t site.com -p stealth -m fuzzing\n"
            "  python -m skopos --setup\n"
            "  python -m skopos --list-modules\n"
        ),
    )
    parser.add_argument("-t", "--target",
                        help="Hedef: IP, domain veya URL")
    parser.add_argument("-tL", "--target-list",
                        help="Hedef listesi dosyası (her satır bir hedef)")
    parser.add_argument("-p", "--profile", default=None,
                        help="Agresiflik profili (stealth|normal|aggressive). "
                             "Varsayılan: config'teki default_profile")
    parser.add_argument("-m", "--modules", default="all",
                        help="Virgülle ayrılmış modül listesi ya da 'all' "
                             "(varsayılan: all)")
    parser.add_argument("-c", "--config", default=None,
                        help="Ek YAML config dosyası (default üstüne birleşir)")
    parser.add_argument("-o", "--output", default=None,
                        help="Çıktı klasörü (config'teki output_dir'i override eder)")
    parser.add_argument("-x", "--extra", action="append", default=[],
                        metavar="MOD=ARGS",
                        help="Bir modüle ham ekstra parametre geçir (kaçış kapısı). "
                             "Tekrarlanabilir. Ör: -x 'nmap=-sU --top-ports 50' "
                             "-x 'fuzzing=-recursion -mc 200,301'")
    parser.add_argument("-i", "--interactive", action="store_true",
                        help="İnteraktif sihirbaz: parametreleri menüden seç, "
                             "değerleri gir, taramayı başlat (isteğe bağlı kaydet)")
    parser.add_argument("--setup", action="store_true",
                        help="Ortam kontrolü: eksik araçları raporla + wordlist indir")
    parser.add_argument("--auto-fetch", action="store_true",
                        help="Tarama sırasında eksik wordlist'leri otomatik indir")
    parser.add_argument("-y", "--yes", action="store_true",
                        help="İndirme onaylarını atla (otomatik evet)")
    parser.add_argument("--wait", type=int, default=0, metavar="SN",
                        help="Hedef erişilemezse (makine boot halindeyse) en "
                             "fazla N saniye bekleyip tekrar dene "
                             "(varsayılan 0 = bekleme)")
    parser.add_argument("--scope", default="",
                        help="İzin verilen kapsam: virgülle ayrılmış IP/CIDR/host "
                             "(ör. 10.129.0.0/16,target.htb). Dışındakiler reddedilir.")
    parser.add_argument("--scope-file", default=None,
                        help="Kapsam dosyası (her satır bir IP/CIDR/host; # yorum)")
    parser.add_argument("--parallel", action="store_true",
                        help="Modülleri bağımlılık dalgalarında paralel çalıştır")
    parser.add_argument("--no-parallel", action="store_true",
                        help="Paralel çalıştırmayı kapat (modüller sıralı)")
    parser.add_argument("--max-parallel", type=int, default=0, metavar="N",
                        help="Aynı anda en fazla N modül (varsayılan config: 4)")
    parser.add_argument("--list-modules", action="store_true",
                        help="Mevcut modülleri listele ve çık")
    parser.add_argument("--list-profiles", action="store_true",
                        help="Mevcut profilleri listele ve çık")
    parser.add_argument("--history", action="store_true",
                        help="Geçmiş taramaları listele (tarih/profil/hedef/port)")
    parser.add_argument("--dry-run", action="store_true",
                        help="Komutları üret ama çalıştırma (ne yapacağını göster)")
    # --- Canlı sonuç arayüzü ---
    parser.add_argument("--serve", action="store_true",
                        help="Taramalar bitince sonuçları canlı web arayüzünde aç")
    parser.add_argument("--serve-host", default="127.0.0.1",
                        help="Arayüzün dinleyeceği adres (varsayılan 127.0.0.1; "
                             "uzaktan erişim için ör. Tailscale IP'si)")
    parser.add_argument("--serve-port", type=int, default=8777,
                        help="Arayüz portu (varsayılan 8777)")
    parser.add_argument("--open", action="store_true",
                        help="Arayüzü tarayıcıda otomatik aç (yalnızca localhost)")
    return parser.parse_args(argv)


def _serve_command(argv):
    """`skopos serve ...`: mevcut taramaları canlı arayüzde gösterir."""
    parser = argparse.ArgumentParser(
        prog="skopos serve",
        description="Taranmış sonuçları (output/) canlı bir web arayüzünde göster.")
    parser.add_argument("-o", "--output", default=None,
                        help="Çıktı klasörü (varsayılan: config'teki output_dir)")
    parser.add_argument("--host", default="127.0.0.1",
                        help="Dinlenecek adres (varsayılan 127.0.0.1). Uzaktan "
                             "erişim için makinenin IP'sini ver (ör. Tailscale IP'si).")
    parser.add_argument("--port", type=int, default=8777, help="Port (varsayılan 8777)")
    parser.add_argument("--open", action="store_true",
                        help="Tarayıcıyı otomatik aç (yalnızca localhost)")
    args = parser.parse_args(argv)
    try:
        cfg = load_config(None)
        output_root = args.output or cfg["general"].get("output_dir", "output")
    except Exception:
        output_root = args.output or "output"
    from .webui import server
    return server.serve(output_root, host=args.host, port=args.port,
                        open_browser=args.open)


def _resolve_targets(args):
    targets = []
    if args.target:
        targets.append(args.target.strip())
    if args.target_list:
        with open(args.target_list, encoding="utf-8") as fh:
            targets += [ln.strip() for ln in fh if ln.strip()
                        and not ln.startswith("#")]
    return targets


def _history(output_root):
    """Geçmiş taramaları (output/**/summary.json) listeler."""
    files = glob.glob(os.path.join(output_root, "**", "summary.json"), recursive=True)
    runs = []
    for f in files:
        try:
            with open(f, encoding="utf-8") as fh:
                s = json.load(fh)
        except (OSError, ValueError):
            continue
        runs.append((s.get("started", ""), s, os.path.dirname(f)))
    if not runs:
        utils.info(f"Henüz tarama yok ({output_root}).")
        return 0

    runs.sort(reverse=True)  # en yeni üstte
    utils.banner(f"Tarama geçmişi ({len(runs)})")
    for i, (started, s, run_dir) in enumerate(runs, 1):
        ports = len(s.get("open_ports", []))
        web = len(s.get("web_assets", []))
        profile = s.get("profile") or "-"
        target = s.get("target", "?")
        print(f"  {utils.C.CYAN}{i:>2}{utils.C.RESET}. {started}  "
              f"{utils.C.BOLD}{profile:<12}{utils.C.RESET} {target:<30} "
              f"{utils.C.GREEN}{ports}p/{web}w{utils.C.RESET}")
        report = os.path.abspath(os.path.join(run_dir, "report.html"))
        print(f"      {utils.C.DIM}{report}{utils.C.RESET}")
    print()
    utils.info("Sonuncuyu aç: xdg-open \"$(find "
               f"{output_root} -name report.html | sort | tail -1)\"")
    return 0


def _resolve_modules(names_arg, registry):
    if names_arg.strip().lower() == "all":
        return list(registry.keys())
    requested = [m.strip() for m in names_arg.split(",") if m.strip()]
    unknown = [m for m in requested if m not in registry]
    if unknown:
        utils.err(f"Bilinmeyen modül(ler): {', '.join(unknown)}")
        utils.info(f"Mevcut: {', '.join(registry.keys())}")
        sys.exit(2)
    return requested


def main(argv=None):
    argv = list(argv if argv is not None else sys.argv[1:])
    # `skopos serve ...` — tarama değil, sonuç arayüzünü başlatır
    if argv and argv[0] == "serve":
        return _serve_command(argv[1:])

    args = _parse_args(argv)

    try:
        cfg = load_config(args.config)
    except Exception as exc:
        utils.err(f"Config yüklenemedi: {exc}")
        return 1

    gen = cfg.setdefault("general", {})
    if args.parallel:
        gen["parallel"] = True
    if args.no_parallel:
        gen["parallel"] = False
    if args.max_parallel:
        gen["max_parallel"] = args.max_parallel

    registry = discover_modules()

    if args.setup:
        from . import doctor
        return doctor.run(cfg, fetch=True, confirm=not args.yes)

    if args.list_modules:
        utils.banner("Mevcut modüller")
        for name, cls in registry.items():
            reqs = ", ".join(cls.requires) or "-"
            print(f"  {utils.C.BOLD}{name}{utils.C.RESET}: {cls.description} "
                  f"{utils.C.DIM}(gerekli: {reqs}){utils.C.RESET}")
        return 0

    if args.list_profiles:
        utils.banner("Mevcut profiller")
        for name in cfg.get("profiles", {}):
            print(f"  {name}")
        return 0

    if args.history:
        output_root = args.output or cfg["general"].get("output_dir", "output")
        return _history(output_root)

    targets = _resolve_targets(args)
    if not targets:
        utils.err("Hedef belirtilmedi. -t ya da -tL kullan. (yardım: -h)")
        return 2

    # Kapsam (scope) koruması: izin dışı hedefleri reddet
    from .core import scope as scope_mod
    scope = scope_mod.load(
        entries=[e for e in args.scope.split(",") if e.strip()],
        path=args.scope_file)
    if not scope.is_empty():
        allowed = [tgt for tgt in targets if scope.allows(tgt)]
        for tgt in targets:
            if tgt not in allowed:
                utils.err(f"KAPSAM DIŞI, atlanıyor: {tgt}")
        if not allowed:
            utils.err("Tüm hedefler kapsam dışı. --scope/--scope-file kontrol et.")
            return 2
        utils.good(f"Kapsam aktif: {len(allowed)}/{len(targets)} hedef izinli.")
        targets = allowed

    output_root = args.output or cfg["general"].get("output_dir", "output")
    os.makedirs(output_root, exist_ok=True)

    overrides = None  # interaktif / kayıtlı-raw modunda {modül: [bayraklar]}

    if args.interactive:
        # --- İnteraktif sihirbaz ---
        from . import wizard
        module_names = _resolve_modules(args.modules, registry)
        overrides = wizard.run_interactive(module_names)
        if not overrides:
            utils.err("Hiçbir interaktif modül seçilmedi.")
            return 2
        module_names = list(overrides.keys())
        profile_name = wizard.ask_name()
        if wizard.ask_save():
            wizard.save_profile(profile_name, overrides)
        profile_cfg = {}
    else:
        profile_name = args.profile or cfg["general"].get("default_profile", "normal")
        try:
            profile_cfg = resolve_profile(cfg, profile_name)
        except ValueError as exc:
            utils.err(str(exc))
            return 2

        if profile_cfg.get("_mode") == "raw":
            # Sihirbazla kaydedilmiş profil: overrides yolundan aynen çalışır
            saved_mods = [m for m in registry if m in profile_cfg]
            if args.modules.strip().lower() == "all":
                module_names = saved_mods
            else:
                module_names = _resolve_modules(args.modules, registry)
            overrides = {m: (profile_cfg.get(m) or {}).get("args", [])
                         for m in module_names if m in profile_cfg}
        else:
            module_names = _resolve_modules(args.modules, registry)

        # CLI ham ekstra parametreleri (sadece normal profil modunda)
        for item in args.extra:
            if "=" not in item:
                utils.err(f"--extra formatı 'MOD=ARGS' olmalı: {item}")
                return 2
            mod, raw = item.split("=", 1)
            mod = mod.strip()
            if mod not in registry:
                utils.err(f"--extra bilinmeyen modül: {mod}")
                return 2
            block = profile_cfg.setdefault(mod, {})
            existing = block.get("extra_args", [])
            if isinstance(existing, str):
                existing = shlex.split(existing)
            block["extra_args"] = list(existing) + shlex.split(raw)

    utils.banner("skopos başlıyor")
    utils.info(f"Profil    : {profile_name}" + (" (interaktif)" if args.interactive else ""))
    utils.info(f"Modüller  : {', '.join(module_names)}")
    utils.info(f"Hedefler  : {', '.join(targets)}")

    if args.dry_run:
        if overrides is not None:
            for tgt in targets:
                utils.banner(f"[DRY-RUN] {tgt}")
                for mod in module_names:
                    flags = " ".join(overrides.get(mod) or []) or "(varsayılan)"
                    print(f"  {utils.C.CYAN}{mod}{utils.C.RESET}: {flags}")
        else:
            _dry_run(targets, module_names, profile_cfg, cfg)
        return 0

    for target in targets:
        try:
            run_scan(target, module_names, profile_cfg, cfg, output_root,
                     auto_fetch=args.auto_fetch, fetch_confirm=not args.yes,
                     profile_name=profile_name, overrides=overrides,
                     wait=args.wait)
        except KeyboardInterrupt:
            utils.warn("Tarama kullanıcı tarafından durduruldu.")
            return 130

    utils.good("Tüm hedefler tamamlandı.")

    if args.serve:
        from .webui import server
        server.serve(output_root, host=args.serve_host, port=args.serve_port,
                     open_browser=args.open)
    return 0


def _dry_run(targets, module_names, profile_cfg, cfg):
    """Gerçekten çalıştırmadan üretilecek komutları göster."""
    for target in targets:
        utils.banner(f"[DRY-RUN] {target}")
        ctx = {"run_dir": "<run_dir>", "target": target}
        for mod_name in _ordered(module_names):
            cls = REGISTRY.get(mod_name)
            if cls is None:
                continue
            module = cls(target, profile_cfg.get(mod_name, {}), cfg, ctx)
            try:
                commands = module.build_commands()
            except Exception as exc:
                utils.warn(f"{mod_name}: komut üretilemedi ({exc})")
                continue
            for cmd in commands:
                shown = list(cmd.argv)
                for secret in (cmd.redact or []):
                    if secret:
                        shown = ["***" if a == secret else a for a in shown]
                print(f"  {utils.C.CYAN}{mod_name}{utils.C.RESET}: "
                      f"{' '.join(shown)}")
