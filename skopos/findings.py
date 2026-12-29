"""
Bulgulardan "önerilen sonraki adımlar" üretir.
Açık portlar + web varlıkları + tespit edilen teknolojilere bakıp
kullanıcının taramadan sonra atacağı mantıklı adımları önerir.

Not: Öneriler "foothold köprüsü" niyetiyle somut komut içerir; amaç
kullanıcıyı recon'dan ilk erişime en kısa yoldan yönlendirmek.
"""

import re

# http(s)://HOST[:port]/... içinden HOST yakalar
_HOSTPAT = re.compile(r"https?://([A-Za-z0-9][A-Za-z0-9.\-]*[A-Za-z0-9])")


def _is_ipish(host):
    """Saf IPv4/sayısal mı (vhost adı değil)."""
    return bool(re.fullmatch(r"[0-9.]+", host))


def _extract_vhosts(summary, target):
    """
    nmap/nikto script çıktılarındaki yönlendirmelerden (redirect/location)
    hedef IP'den farklı host adlarını (vhost) çıkarır.
    Dönüş: {host: port} sözlüğü.
    """
    hosts = {}
    for scr in summary.get("scripts", []):
        out = scr.get("output", "") or ""
        low = out.lower()
        if "redirect" not in low and "location" not in low:
            continue
        for h in _HOSTPAT.findall(out):
            h = h.rstrip(".").lower()
            if _is_ipish(h) or "." not in h:
                continue
            if h == str(target).lower():
                continue
            hosts.setdefault(h, scr.get("port"))
    return hosts


def _looks_fastapi(blob):
    """Uvicorn/FastAPI/Starlette izleri — otomatik API dokümanı adaylarıdır."""
    low = blob.lower()
    return any(k in low for k in ("uvicorn", "fastapi", "starlette"))


def _base_domain(host):
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def build_suggestions(summary):
    """summary'den [{text, cmd?}] listesi üretir."""
    target = summary.get("target", "")
    ports = summary.get("open_ports", [])
    web = summary.get("web_assets", [])
    # URL hedefte (nmap çalışmadıysa) hedefi web varlığı say ki öneri boş kalmasın
    if not web and target.startswith("http"):
        web = [{"host": target, "url": target, "tech": [], "server": ""}]
    services = {op.get("service", "") for op in ports}
    portnums = {op.get("port") for op in ports}
    sugg = []

    # --- Web varlıkları ---
    for wa in web:
        techs = ", ".join(wa.get("tech") or []) or "web"
        low = (techs + " " + (wa.get("server") or "")).lower()
        sugg.append({
            "text": f"Web uygulaması ({techs}) — tarayıcıda aç: {wa['url']}",
            "cmd": f"python3 -m skopos -t {wa['host']} -m fuzzing,web -p normal",
        })
        # FastAPI/Uvicorn: otomatik dokümanlar klasik ilk-erişim enum noktasıdır
        if _looks_fastapi(low):
            sugg.append({
                "text": f"FastAPI/Uvicorn API ({wa['url']}) — otomatik dokümanları incele "
                        f"(/docs · /redoc); tüm uç noktalar için OpenAPI şemasını çek",
                "cmd": f"curl -s {wa['url']}/openapi.json | python3 -m json.tool | grep -E '\"/'",
            })
        if "wordpress" in low:
            sugg.append({"text": "WordPress → eklenti/kullanıcı taraması",
                         "cmd": f"wpscan --url {wa['url']} --enumerate u,vp"})
        if "jenkins" in low:
            sugg.append({"text": "Jenkins → /script konsolu ve bilinen RCE'leri dene"})
        if "grafana" in low:
            sugg.append({"text": "Grafana → CVE-2021-43798 path traversal dene"})
        if "gitlab" in low or "gitea" in low:
            sugg.append({"text": "Git servisi → açık repolar / kayıt açık mı kontrol et"})
        if "tomcat" in low:
            sugg.append({"text": "Tomcat → /manager (default creds) ve WAR upload dene"})
        if "phpmyadmin" in low:
            sugg.append({"text": "phpMyAdmin → varsayılan/zayıf DB kimlik bilgisi dene"})

    # --- API uç noktaları (apienum/OpenAPI) ---
    inter_eps = [e for e in (summary.get("api_endpoints") or [])
                 if e.get("interesting")]
    for e in inter_eps[:6]:
        body = " -H 'Content-Type: application/json' -d '{}'" if e.get("has_body") else ""
        hint = "gövde ile dene" if e.get("has_body") else "incele"
        sugg.append({
            "text": f"API ucu ({e['method']} {e['path']}) — {hint}"
                    + (f": {e['summary']}" if e.get("summary") else ""),
            "cmd": f"curl -s -X {e['method']} {e['url']}{body}",
        })

    # --- Vhost (HTTP yönlendirmesi başka bir host adına) ---
    # HTB/CTF'de en sık atlanan adım: nginx/apache bir vhost'a yönlendirir,
    # IP ile gezince göremezsin. /etc/hosts'a ekleyip Host header ile bak.
    for host, _port in _extract_vhosts(summary, target).items():
        sugg.append({
            "text": f"Vhost tespit edildi: {host} — /etc/hosts'a ekle, sonra adıyla tara",
            "cmd": f"echo '{target} {host}' | sudo tee -a /etc/hosts && "
                   f"python3 -m skopos -t {host} -p normal",
        })
        sugg.append({
            "text": f"{host} için alt-vhost brute (Host header FUZZ) düşün",
            "cmd": f"ffuf -u http://{target}/ -H 'Host: FUZZ.{_base_domain(host)}' "
                   f"-w <wordlist> -ac",
        })

    # --- Diğer servisler ---
    if "ssh" in services or 22 in portnums:
        sshv = next((f"{op.get('product','')} {op.get('version','')}".strip()
                     for op in ports if op.get("service") == "ssh"), "")
        sugg.append({"text": f"SSH açık ({sshv}) — sürüm zafiyeti ara / zayıf kimlik dene",
                     "cmd": "searchsploit openssh"})
    if "ftp" in services or 21 in portnums:
        sugg.append({"text": "FTP açık — anonim giriş dene",
                     "cmd": f"ftp {target}"})
    if portnums & {139, 445} or {"microsoft-ds", "netbios-ssn"} & services:
        sugg.append({"text": "SMB açık — paylaşım ve kullanıcıları listele",
                     "cmd": f"enum4linux -a {target}"})
    if 3306 in portnums or "mysql" in services:
        sugg.append({"text": "MySQL açık — varsayılan/zayıf kimlik bilgisi dene"})
    if 3389 in portnums or "ms-wbt-server" in services:
        sugg.append({"text": "RDP açık — kimlik bilgisi / BlueKeep (CVE-2019-0708) kontrol et"})
    if {389, 636, 88} & portnums:
        sugg.append({"text": "LDAP/Kerberos açık — Active Directory ortamı olabilir, "
                             "bloodhound modülünü düşün"})

    if not sugg:
        sugg.append({"text": "Belirgin bir sonraki adım çıkmadı — "
                             "-p- ile tüm portları tara ya da -sC/-sV ekleyerek derinleş."})
    return sugg
