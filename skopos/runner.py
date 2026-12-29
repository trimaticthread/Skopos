"""Orkestratör: modülleri keşfeder, sırayla çalıştırır, çıktıları toplar."""

import datetime
import importlib
import io
import json
import os
import pkgutil
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed

from . import utils, report, findings, curate
from .core import finding as finding_model
from .core import reachability
from .core import oob
from .module_base import REGISTRY

# Modüllerin çalıştırılacağı kanonik sıra (bağımlılık zinciri).
#   nmap     : açık portlar + web hedeflerini çıkarır (ctx'e yazar)
#   subdomain/crtsh : alt-alan adlarını toplar (aktif + pasif OSINT)
#   probe    : nmap web hedefleri + subdomainleri canlı mı diye dener,
#              canlı olanları web_targets'a ekleyerek zinciri besler
#   fuzzing/web : zenginleşmiş web hedeflerini tarar
DEFAULT_ORDER = ["dns", "nmap", "subdomain", "crtsh", "probe", "vhost", "svcenum",
                 "fuzzing", "web", "apienum", "nuclei", "exploits"]


def discover_modules():
    """skopos/modules altındaki tüm modülleri import eder -> REGISTRY dolar."""
    from . import modules as modules_pkg

    for _finder, mod_name, _ispkg in pkgutil.iter_modules(modules_pkg.__path__):
        importlib.import_module(f"{modules_pkg.__name__}.{mod_name}")
    return REGISTRY


def _sanitize(target):
    """Hedefi klasör adı olarak güvenli hale getir."""
    return re.sub(r"[^A-Za-z0-9._-]", "_", target)


def _ordered(selected):
    """Seçili modülleri kanonik sıraya diz; sırada olmayanları sona ekle."""
    in_order = [m for m in DEFAULT_ORDER if m in selected]
    extras = [m for m in selected if m not in DEFAULT_ORDER]
    return in_order + extras


# Modül bağımlılıkları (hangi modülün ctx çıktısına ihtiyaç duyar).
# Paralel orchestrator bunları kullanıp bağımsız modülleri aynı dalgada koşar.
MODULE_DEPS = {
    "dns": [], "nmap": [], "subdomain": [], "crtsh": [],
    "probe": ["nmap", "subdomain", "crtsh"],
    "vhost": ["nmap", "probe"],
    "svcenum": ["vhost", "probe"],
    "fuzzing": ["nmap", "probe"],
    "web": ["nmap", "probe"],
    "apienum": ["nmap", "probe", "vhost"],
    "nuclei": ["nmap", "probe", "vhost"],
    "exploits": ["nmap", "probe", "web", "vhost", "svcenum"],
}


def _waves(selected):
    """Seçili modülleri bağımlılık dalgalarına böler (aynı dalga = paralel)."""
    sel = set(selected)
    deps = {m: [d for d in MODULE_DEPS.get(m, []) if d in sel] for m in sel}
    done, waves, remaining = set(), [], set(sel)
    while remaining:
        ready = [m for m in remaining if all(d in done for d in deps[m])]
        if not ready:  # beklenmedik döngü -> kalanları tek dalgada çalıştır
            ready = list(remaining)
        ready.sort(key=lambda m: DEFAULT_ORDER.index(m) if m in DEFAULT_ORDER else 99)
        waves.append(ready)
        done |= set(ready)
        remaining -= set(ready)
    return waves


def _execute_module(mod_name, target, profile_cfg, cfg, ctx, overrides, run_dir,
                    buffered=False):
    """Tek modülü çalıştırır; (summary_entry, çıktı_metni) döndürür.
    buffered=True ise modülün tüm çıktısı thread-local tampona yazılır (paralel)."""
    buf = io.StringIO()
    if buffered:
        utils.set_sink(buf)
    try:
        cls = REGISTRY.get(mod_name)
        if cls is None:
            utils.err(f"Bilinmeyen modül: {mod_name}")
            return {"status": "unknown"}, buf.getvalue()
        utils.banner(f"Modül: {cls.name} — {cls.description}")
        module = cls(target, profile_cfg.get(mod_name, {}), cfg, ctx)
        missing = [b for b in module.runtime_requires() if not utils.which(b)]
        if missing:
            utils.err(f"Eksik araç(lar): {', '.join(missing)} — modül atlanıyor.")
            return {"status": "skipped_missing_tool", "missing": missing}, buf.getvalue()
        if getattr(module, "native", False):
            try:
                module.native_run()
                return {"status": "done", "commands": ["(native)"]}, buf.getvalue()
            except Exception as exc:
                utils.err(f"{mod_name} hata: {exc}")
                return {"status": "error", "error": str(exc)}, buf.getvalue()
        try:
            if overrides is not None and mod_name in overrides:
                commands = module.interactive_command(overrides[mod_name] or [])
            else:
                commands = module.build_commands()
        except Exception as exc:
            utils.err(f"{mod_name} komut üretiminde hata: {exc}")
            return {"status": "error", "error": str(exc)}, buf.getvalue()
        if not commands:
            return {"status": "no_commands"}, buf.getvalue()
        cmd_timeout = (module.pcfg.get("max_time")
                       or cfg.get("general", {}).get("command_timeout") or None)
        results = []
        for cmd in commands:
            logfile = os.path.join(run_dir, f"{mod_name}_{cmd.label}.log")
            rc, out = utils.stream_command(cmd.argv, logfile=logfile,
                                           redact=cmd.redact, timeout=cmd_timeout)
            results.append((cmd, rc, out))
        try:
            module.post_process(results)
        except Exception as exc:
            utils.warn(f"{mod_name} post_process hatası: {exc}")
        return ({"status": "done",
                 "commands": [" ".join(c.argv) for c, _, _ in results]}, buf.getvalue())
    finally:
        if buffered:
            utils.clear_sink()


def run_scan(target, module_names, profile_cfg, cfg, output_root,
             auto_fetch=False, fetch_confirm=True, profile_name=None,
             overrides=None, wait=0):
    """
    Tek bir hedef için seçili modülleri çalıştırır.
    overrides : {modül: [ham bayraklar]} verilirse o modül için build_commands
                yerine interactive_command(seçilenler) kullanılır (interaktif mod).
    profile_name : verilirse çıktı output/<isim>/<hedef>/<zaman>/ altına yazılır.
    """
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    if profile_name:
        run_dir = os.path.join(output_root, _sanitize(profile_name),
                               _sanitize(target), ts)
    else:
        run_dir = os.path.join(output_root, _sanitize(target), ts)
    os.makedirs(run_dir, exist_ok=True)

    ctx = {"run_dir": run_dir, "target": target,
           "auto_fetch": auto_fetch, "fetch_confirm": fetch_confirm}
    summary = {"target": target, "profile": profile_name,
               "profile_settings": profile_cfg, "started": ts, "modules": {}}

    utils.banner(f"HEDEF: {target}   (çıktı: {run_dir})")

    # --- Dürüst erişim ön-kontrolü (-Pn nmap her zaman "up" der) ---
    if not target.lower().startswith(("http://", "https://")):
        host = reachability.host_of(target)
        ok, found, waited = reachability.wait_reachable(host, wait=wait)
        summary["reachable"] = ok
        if ok:
            extra = f" — {waited:.0f}s beklendi" if waited > 3 else ""
            utils.good(f"Erişim: {host} canlı (açık: "
                       f"{', '.join(map(str, found))}){extra}")
        else:
            utils.warn(f"Erişim YOK: {host} yaygın portlarda cevap vermiyor.")
            utils.warn("  Olası sebep: makine boot halinde · VPN bölgesi "
                       "uyuşmuyor · host kapalı.")
            utils.warn("  (-Pn kullanan nmap yine de 'host up' der; bu "
                       "kontrol gerçek TCP denemesidir.)")
            if not wait:
                utils.info("  Makine yeni açıldıysa: --wait 120 ile boot'u bekle.")

    # --- OOB/egress ön-bilgisi: callback IP + yerel firewall uyarısı ---
    try:
        pf = oob.preflight(reachability.host_of(target))
        summary["oob"] = pf
        utils.info(f"OOB: callback IP = {pf['callback_ip']} "
                   f"(XXE/SSRF/SQLi-OOB testlerinde bu adresi kullan)")
        if pf.get("ufw_active"):
            utils.warn("OOB: yerel ufw AKTİF — hedeften gelen callback'ler "
                       "sessizce düşebilir. Gerekirse VPN arabirimine izin ver: "
                       "sudo ufw allow in on <vpn-if> to any port <port>")
    except Exception:
        pass

    # --- Orchestrator: sıralı ya da DAG-paralel ---
    parallel = bool(cfg.get("general", {}).get("parallel", False))
    if profile_name == "stealth":
        parallel = False  # stealth her zaman sıralı (nazik)
    max_par = int(cfg.get("general", {}).get("max_parallel", 4) or 4)

    if parallel and max_par > 1:
        utils.info(f"Orchestrator: paralel (DAG, en fazla {max_par} eşzamanlı)")
        for wave in _waves(module_names):
            if len(wave) == 1:
                entry, _out = _execute_module(wave[0], target, profile_cfg, cfg,
                                              ctx, overrides, run_dir, buffered=False)
                summary["modules"][wave[0]] = entry
                continue
            outputs = {}
            with ThreadPoolExecutor(max_workers=min(max_par, len(wave))) as pool:
                futs = {pool.submit(_execute_module, m, target, profile_cfg, cfg,
                                    ctx, overrides, run_dir, True): m for m in wave}
                for fut in as_completed(futs):
                    m = futs[fut]
                    try:
                        outputs[m] = fut.result()
                    except Exception as exc:
                        outputs[m] = ({"status": "error", "error": str(exc)}, "")
            for m in wave:  # deterministik: dalga sırasına göre bas
                entry, out = outputs[m]
                sys.stdout.write(out)
                summary["modules"][m] = entry
    else:
        for mod_name in _ordered(module_names):
            entry, _out = _execute_module(mod_name, target, profile_cfg, cfg,
                                          ctx, overrides, run_dir, buffered=False)
            summary["modules"][mod_name] = entry

    # ctx'te biriken keşif verilerini özete ekle
    for key in ("open_ports", "web_targets", "subdomains", "wordlists",
                "web_assets", "scripts", "host_info", "os", "dns", "probe",
                "nuclei", "api_endpoints", "api_specs", "api_docs",
                "vhosts", "svc_enum", "exploit_leads", "searchsploit",
                "api_json"):
        if ctx.get(key):
            summary[key] = ctx[key]

    # Servis parmak-izi: web varlıkları + vhost'lardan kategorili servis listesi
    try:
        from .core import fingerprint
        summary["services"] = fingerprint.services_from_assets(
            summary.get("web_assets"), summary.get("vhosts"))
    except Exception as exc:
        utils.warn(f"Servis parmak-izi başarısız: {exc}")
        summary["services"] = []

    # Bulgulardan önerilen sonraki adımları üret
    summary["suggestions"] = findings.build_suggestions(summary)

    # Kürasyon: ham çıktılardan sadece önemli bulguları seç + ozet.txt yaz
    txt_path = os.path.join(run_dir, "ozet.txt")
    try:
        summary["key_findings"] = curate.curate(summary, run_dir)
    except Exception as exc:
        utils.warn(f"Kürasyon başarısız: {exc}")
        txt_path = None

    # Birleşik bulgu modeli: ham keşif verisini severity'li, filtrelenebilir
    # tek tip Finding listesine indirger (canlı arayüz + rapor bunu kullanır).
    try:
        summary["findings"] = finding_model.build_findings(summary)
        summary["severity_counts"] = finding_model.severity_counts(summary["findings"])
    except Exception as exc:
        utils.warn(f"Finding üretimi başarısız: {exc}")

    summary_path = os.path.join(run_dir, "summary.json")
    with open(summary_path, "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2, ensure_ascii=False)

    # HTML rapor üret
    report_path = None
    try:
        report_path = report.write_html(summary, run_dir)
    except Exception as exc:
        utils.warn(f"HTML rapor üretilemedi: {exc}")

    _print_summary(summary, summary_path, report_path, txt_path)
    return summary


def _print_summary(summary, summary_path, report_path, txt_path=None):
    """Tarama sonunda terminale okunur bir özet basar."""
    utils.banner("Tarama özeti")

    ops = summary.get("open_ports", [])
    if ops:
        utils.good(f"Açık portlar ({len(ops)}):")
        for op in ops:
            ver = f" — {op['product']} {op.get('version','')}".rstrip()
            print(f"      {op['port']}/{op['proto']}  {op['service']}{ver if op.get('product') else ''}")
    else:
        utils.info("Açık port bulunamadı.")

    for wa in summary.get("web_assets", []):
        tech = f"  [{', '.join(wa['tech'])}]" if wa.get("tech") else ""
        utils.good(f"Web varlığı: {wa['url']}{tech}")
    if summary.get("os"):
        utils.info("OS ipucu: " + ", ".join(summary["os"]))
    if summary.get("subdomains"):
        utils.good(f"Subdomain: {len(summary['subdomains'])} adet")

    specs = summary.get("api_specs") or []
    if specs:
        eps = summary.get("api_endpoints") or []
        inter = [e for e in eps if e.get("interesting")]
        utils.good(f"API şeması: {len(specs)} ({len(eps)} uç, {len(inter)} ilginç)")
        for e in inter[:8]:
            s = f"  — {e['summary']}" if e.get("summary") else ""
            print(f"      {e['method']} {e['url']}{s}")

    vhosts = summary.get("vhosts") or []
    if vhosts:
        vi = [v for v in vhosts if v.get("interesting")]
        utils.good(f"Vhost: {len(vhosts)} sanal host ({len(vi)} ilginç)")
        for v in vhosts[:10]:
            tech = f"  [{', '.join(v['tech'])}]" if v.get("tech") else ""
            star = " *" if v.get("interesting") else ""
            print(f"      [{v['status']}] {v['host']}{tech}{star}")

    services = summary.get("services") or []
    if services:
        cats = {}
        for s in services:
            cats.setdefault(s.get("category") or "?", set()).add(s["service"])
        line = "; ".join(f"{c}: {', '.join(sorted(v))}" for c, v in sorted(cats.items()))
        utils.good(f"Servisler → {line}")

    # Modül durumları tek satırda
    parts = []
    for name, info in summary.get("modules", {}).items():
        st = info.get("status", "?")
        mark = {"done": "✓", "error": "✗"}.get(st, "•" if st.startswith("skipped") else "·")
        parts.append(f"{mark} {name}")
    if parts:
        utils.info("Modüller: " + "   ".join(parts))

    # Kürasyon: öne çıkan bulgular
    kf = summary.get("key_findings", {})
    if kf.get("ffuf_note"):
        utils.warn("ffuf: " + kf["ffuf_note"])
    if kf.get("ffuf_hits"):
        utils.good(f"Bulunan dizinler ({len(kf['ffuf_hits'])}):")
        for h in kf["ffuf_hits"][:12]:
            print(f"      [{h['status']}] {h['url']}")
    if kf.get("nikto"):
        utils.good("Nikto (önemli):")
        if kf.get("nikto_caveat"):
            utils.warn("  (SPA — bu bulgular YANLIŞ POZİTİF olabilir, doğrula)")
        for n in kf["nikto"][:8]:
            print(f"      - {n}")

    # Önerilen sonraki adımlar
    sugg = summary.get("suggestions", [])
    if sugg:
        print()
        utils.good("Önerilen sonraki adımlar:")
        for s in sugg:
            print(f"      • {s['text']}")
            if s.get("cmd"):
                print(f"        {utils.C.DIM}$ {s['cmd']}{utils.C.RESET}")

    print()
    if txt_path:
        utils.good(f"TXT özet  : {txt_path}")
    utils.good(f"JSON özet : {summary_path}")
    if report_path:
        utils.good(f"HTML rapor: {report_path}")
        utils.info(f"Tarayıcıda aç: xdg-open {report_path}")
