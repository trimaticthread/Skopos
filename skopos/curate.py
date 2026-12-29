"""
Kürasyon katmanı: ham modül çıktılarından SADECE önemli bulguları seçer.
- ffuf: baskın (tekrar eden) cevap grubunu gürültü sayıp eler, farklıları tutar.
- nikto: 'header missing' türü gürültüyü atar, önemli bulguları öne alır.
Hem ozet.txt hem raporun 'Öne Çıkan Bulgular' bölümü bunu kullanır.
"""

import glob
import json
import os
import re
from collections import Counter

# Araçlar çıktıya ANSI renk kodu basabilir (ör. whatweb "Script\x1b[0m[module]");
# eşleştirmeden önce temizlenmeli yoksa substring'ler kırılır.
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _read(path):
    """Log dosyasını okuyup ANSI renk kodlarını temizler."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return _ANSI.sub("", fh.read())
    except OSError:
        return ""

# nikto'da gürültü sayılan (elenecek) satırlar
_NIKTO_NOISE = re.compile(
    r"(Suggested security header missing|X-Frame-Options header is deprecated|"
    r"X-Content-Type-Options header is not set|No CGI Directories|"
    r"Failed to check for updates|Start Time|End Time|Target IP|Target Hostname|"
    r"Target Port|Nikto v|requests:.*items reported|Platform:|No banner retrieved|"
    r"host\(s\) tested)", re.I)
# nikto'da önemli sayılan (öne alınacak) izler
_NIKTO_IMPORTANT = re.compile(
    r"(/admin|/backup|/\.git|/config|/login|osvdb|CVE-|phpmyadmin|"
    r"indexing|default (file|account|credential)|outdated|/robots\.txt|"
    r"allowed http methods|PUT |DELETE |TRACE|shell|upload|/\.env|/\.htaccess)",
    re.I)


def _curate_ffuf(run_dir):
    """ffuf JSON'larından baskın grubu eleyip anlamlı hitleri döndürür."""
    hits = []
    for jf in sorted(glob.glob(os.path.join(run_dir, "ffuf*.json"))):
        try:
            with open(jf, encoding="utf-8", errors="replace") as fh:
                data = json.load(fh)
        except (OSError, ValueError):
            continue
        for r in data.get("results", []):
            hits.append({"url": r.get("url", ""),
                         "input": (r.get("input") or {}).get("FUZZ", ""),
                         "status": r.get("status"), "length": r.get("length")})
    if not hits:
        return [], None

    combo = Counter((h["status"], h["length"]) for h in hits)
    (dom_status, dom_len), dom_count = combo.most_common(1)[0]
    interesting = hits
    note = None
    # Baskın grup toplamın yarısından fazlaysa ve çoksa -> gürültü kabul et
    if dom_count > 10 and dom_count / len(hits) > 0.5:
        interesting = [h for h in hits
                       if (h["status"], h["length"]) != (dom_status, dom_len)]
        if not interesting:
            if dom_status in (301, 302):
                note = (f"Tüm {len(hits)} cevap aynı ({dom_status}, size {dom_len}) "
                        f"— sunucu her şeyi yönlendiriyor. Muhtemelen sanal host "
                        f"(vhost): hedef domaini /etc/hosts'a ekleyip tekrar dene.")
            else:
                note = (f"Tüm cevaplar aynı ({dom_status}, size {dom_len}); "
                        f"anlamlı bir fark yok (wildcard yanıt).")
    return interesting[:40], note


_FILE_EXT_RE = re.compile(r"\.[A-Za-z0-9]{1,6}$")
_API_RE = re.compile(r"(/api/|/api$|/v[0-9]+/|/rest/|/graphql|/swagger|"
                     r"/oauth|/token|\.json$)", re.I)


def _classify_ffuf(hits):
    """ffuf hitlerini tipe göre ayır: dizinler / dosyalar / API uçları."""
    dirs, files, apis = [], [], []
    for h in hits:
        word = h.get("input") or ""
        url = h.get("url") or ""
        if _API_RE.search(url) or "api" in word.lower():
            apis.append(h)
        elif _FILE_EXT_RE.search(word) or _FILE_EXT_RE.search(url.split("?")[0]):
            files.append(h)
        else:
            dirs.append(h)
    return dirs, files, apis


def _detect_spa(run_dir):
    """whatweb çıktısından SPA/JS uygulaması işareti arar (Script[module] vb.)."""
    for lf in glob.glob(os.path.join(run_dir, "*whatweb*.log")):
        content = _read(lf)  # ANSI temizlenmiş
        if re.search(r"Script\[module\]|Next\.?js|React|Angular|Vue|webpack|"
                     r"Nuxt|Svelte", content, re.I):
            return True
    return False


def _curate_nikto(run_dir):
    """nikto log'larından gürültüyü eleyip önemli bulguları döndürür."""
    lines = []
    for lf in sorted(glob.glob(os.path.join(run_dir, "*nikto*.log"))):
        for ln in _read(lf).splitlines():
            ln = ln.strip()
            if not ln.startswith("+") or _NIKTO_NOISE.search(ln):
                continue
            lines.append(ln.lstrip("+ ").strip())
    important = [l for l in lines if _NIKTO_IMPORTANT.search(l)]
    other = [l for l in lines if l not in important]
    return (important + other)[:20]


def curate(summary, run_dir):
    """key_findings üretir ve ozet.txt yazar; key_findings döndürür."""
    ffuf_hits, ffuf_note = _curate_ffuf(run_dir)
    dirs, files, apis = _classify_ffuf(ffuf_hits)
    nikto = _curate_nikto(run_dir)
    spa = _detect_spa(run_dir)
    key = {"ffuf_note": ffuf_note,
           "ffuf_dirs": dirs, "ffuf_files": files, "ffuf_apis": apis,
           "nikto": nikto,
           # SPA'da nikto her yola 200 aldığı için bulgular yanlış pozitif olabilir
           "nikto_caveat": bool(spa and nikto),
           "subdomains": summary.get("subdomains", [])}
    _write_txt(summary, key, run_dir)
    return key


def _write_txt(summary, key, run_dir):
    """İnsan-okur temiz özet: ozet.txt"""
    out = []
    add = out.append
    add("=" * 62)
    add(f"  SKOPOS ÖZET  —  {summary.get('target', '')}")
    add("=" * 62)
    add(f"Profil : {summary.get('profile', '-')}")
    add(f"Zaman  : {summary.get('started', '-')}")
    if summary.get("os"):
        add(f"OS     : {', '.join(summary['os'])}")

    add("\n── AÇIK PORTLAR ──")
    for op in summary.get("open_ports", []):
        pv = " ".join(x for x in (op.get("product"), op.get("version")) if x)
        add(f"  {op['port']}/{op['proto']:<4} {op['service']:<10} {pv}")

    if summary.get("web_assets"):
        add("\n── WEB VARLIKLARI ──")
        for wa in summary["web_assets"]:
            tech = ", ".join(wa.get("tech") or []) or "-"
            title = f'  "{wa["title"]}"' if wa.get("title") else ""
            add(f"  {wa['url']}   [{tech}]{title}")

    if summary.get("api_specs"):
        eps = summary.get("api_endpoints") or []
        add("\n── API UÇLARI (OpenAPI) ──")
        for sp in summary["api_specs"]:
            meta = (sp.get("title", "") + " " + sp.get("version", "")).strip()
            add(f"  {sp['spec_url']}  [{meta}]  {sp['count']} uç")
        inter = [e for e in eps if e.get("interesting")]
        if inter:
            add(f"  — ilginç uçlar ({len(inter)}):")
            for e in inter[:20]:
                s = f"  — {e['summary']}" if e.get("summary") else ""
                add(f"      {e['method']:<6} {e['path']}{s}")
    elif summary.get("api_docs"):
        add("\n── API DOKÜMANI ──")
        for d in summary["api_docs"]:
            add(f"  {d['doc_url']}  (makine-okur şema yok)")

    if summary.get("api_json"):
        add("\n── JSON API (spec yok) ──")
        for h in summary["api_json"]:
            add(f"  [{h['status']}] {h['base']}{h['path']}  {h.get('snippet', '')}")

    if summary.get("vhosts"):
        add(f"\n── SANAL HOSTLAR ({len(summary['vhosts'])}) ──")
        for v in summary["vhosts"]:
            tech = ("  [" + ", ".join(v.get("tech") or []) + "]") if v.get("tech") else ""
            star = "  *" if v.get("interesting") else ""
            ttl = f'  "{v["title"]}"' if v.get("title") else ""
            add(f"  [{v['status']}] {v['host']}{tech}{ttl}{star}")

    if summary.get("services"):
        add(f"\n── SERVİSLER ({len(summary['services'])}) ──")
        for s in summary["services"]:
            cat = f"  ({s['category']})" if s.get("category") else ""
            add(f"  {s['service']}{cat}  @ {s['where']}")

    if summary.get("svc_enum"):
        add("\n── DB/SERVİS ENUM ──")
        for r in summary["svc_enum"]:
            add(f"  [{r['state']}] {r['service']} @ {r['where']} — {r['detail']}")
            if r.get("cred"):
                add(f"      KİMLİK: {r['cred']}")
            for d in r.get("data", []):
                add(f"      {d['q']}: " + ", ".join(d["rows"][:15]))

    if summary.get("exploit_leads"):
        hv = summary.get("searchsploit")
        add("\n── EXPLOIT İPUÇLARI ──" + ("" if hv else "  (searchsploit yok — komutlar)"))
        for ld in summary["exploit_leads"]:
            if ld.get("hits"):
                add(f"  {(ld['product'] + ' ' + ld['version']).strip()}:")
                for h in ld["hits"][:5]:
                    add(f"      [{h['type']}] {h['title']}  ({h['path']})")
            else:
                add(f"  $ searchsploit {ld['term']}")

    def _hits(hits):
        for h in hits:
            add(f"  [{h['status']}] {h['url']}  (size {h['length']})")

    if key["ffuf_note"]:
        add("\n── DİZİN KEŞFİ (ffuf) ──")
        add(f"  ! {key['ffuf_note']}")
    elif not (key["ffuf_dirs"] or key["ffuf_files"] or key["ffuf_apis"]):
        add("\n── DİZİN KEŞFİ (ffuf) ──")
        add("  (anlamlı sonuç yok)")
    else:
        if key["ffuf_dirs"]:
            add(f"\n── DİZİNLER ({len(key['ffuf_dirs'])}) ──")
            _hits(key["ffuf_dirs"])
        if key["ffuf_files"]:
            add(f"\n── DOSYALAR ({len(key['ffuf_files'])}) ──")
            _hits(key["ffuf_files"])
        if key["ffuf_apis"]:
            add(f"\n── API / İLGİNÇ UÇLAR ({len(key['ffuf_apis'])}) ──")
            _hits(key["ffuf_apis"])

    if key["subdomains"]:
        add(f"\n── SUBDOMAINLER ({len(key['subdomains'])}) ──")
        for s in key["subdomains"]:
            add(f"  {s}")

    if key["nikto"]:
        add("\n── NIKTO (önemli) ──")
        if key.get("nikto_caveat"):
            add("  ! DİKKAT: uygulama SPA (her yola 200 dönüyor) — aşağıdaki")
            add("    bulgular büyük olasılıkla YANLIŞ POZİTİF. Tarayıcıda doğrula.")
        for n in key["nikto"]:
            add(f"  - {n}")

    if summary.get("suggestions"):
        add("\n── ÖNERİLEN SONRAKİ ADIMLAR ──")
        for s in summary["suggestions"]:
            add(f"  → {s['text']}")
            if s.get("cmd"):
                add(f"      $ {s['cmd']}")

    path = os.path.join(run_dir, "ozet.txt")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out) + "\n")
    return path
