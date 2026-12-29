"""
Vhost (sanal host) keşfi + auto-pivot — pür-Python, harici araç gerektirmez.

Bir web sunucusu (ör. nginx) tek IP üzerinde birden çok siteyi Host
başlığına göre sunabilir. IP ile gezince bunları göremezsin. Bu modül:
  1. nmap/redirect çıktısından vhost adlarını toplar (ör. ...redirect to
     http://api.htb-airport.htb/) — doğrulanmış vhost sayar.
  2. Keşfedilen üst-domain üzerinde (htb-airport.htb) FUZZ.<domain> brute yapar;
     rastgele bir Host ile kalibre edilen baseline'dan farklı cevap verenleri
     gerçek vhost kabul eder.
  3. Bulunan her vhost'u Host başlığıyla GET'leyip durum/sunucu/başlık/teknoloji
     çıkarır ve 'ilginç' olanları (db/admin/internal/console...) işaretler.

Redirect İZLENMEZ: çözülemeyen .htb adlarında DNS kilidi olmaz; baseline
karşılaştırması da temiz kalır. Yalnızca stdlib (urllib) kullanır.
"""

from __future__ import annotations

import os
import re
import ssl
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from ..module_base import BaseModule, register
from .. import utils
from ..core import fingerprint

_BUNDLED = os.path.join(os.path.dirname(__file__), "..", "data",
                        "wordlists", "vhost_common.txt")
_HOSTPAT = re.compile(r"https?://([A-Za-z0-9][A-Za-z0-9.\-]*[A-Za-z0-9])")
# iç/lab alan üst-seviye adları: sayfa içeriğinde geçen bu adlar vhost adayı
_LAB_TLDS = ("htb", "local", "internal", "lan", "corp", "test", "home",
             "lab", "intra", "dev")


def _is_lab_host(h):
    """Nokta içeren, IP olmayan ve bir lab-TLD ile biten host adı mı."""
    if not h or "." not in h or re.fullmatch(r"[0-9.]+", h):
        return False
    return h.rsplit(".", 1)[-1] in _LAB_TLDS
# teknoloji imzaları (header + gövde)
_TECH = ("nginx", "Apache", "IIS", "uvicorn", "gunicorn", "Werkzeug", "Flask",
         "Django", "Express", "Tomcat", "Jetty", "ClickHouse", "Elasticsearch",
         "Kibana", "Grafana", "Kafka", "Redpanda", "phpMyAdmin", "Adminer",
         "GitLab", "Gitea", "Jenkins", "Keycloak", "MinIO", "Vault")
# header adlarından servis ipucu (X-ClickHouse-* gibi)
_HDR_SIG = {
    "x-clickhouse": "ClickHouse", "x-elastic-product": "Elasticsearch",
    "x-kibana": "Kibana", "x-influxdb": "InfluxDB", "x-grafana": "Grafana",
}
_INTERESTING = re.compile(
    r"^(db|database|admin|internal|dev|staging|stage|test|qa|console|kafka|"
    r"redpanda|redis|nats|rabbit|grafana|kibana|elastic|vault|git|gitlab|"
    r"jenkins|portal|dashboard|auth|sso|keycloak|backup|mon|metric|phpmyadmin|"
    r"adminer|minio|registry|ingest|worker|queue|mq)", re.I)


def _unverified_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def _parent(host):
    """api.htb-airport.htb -> htb-airport.htb (brute için üst domain)."""
    parts = host.split(".")
    return ".".join(parts[1:]) if len(parts) > 2 else host


@register
class VhostModule(BaseModule):
    name = "vhost"
    description = "Vhost keşfi (redirect + brute) + Host-header probe — araç gerekmez"
    requires = []
    native = True

    def _opener(self):
        if getattr(self, "_op", None) is None:
            https = urllib.request.HTTPSHandler(context=_unverified_ctx())
            self._op = urllib.request.build_opener(_NoRedirect, https)
        return self._op

    def _redirect_hosts(self):
        """nmap/redirect script çıktılarından IP olmayan host adları."""
        hosts = set()
        for scr in self.ctx.get("scripts", []) or []:
            out = scr.get("output", "") or ""
            low = out.lower()
            if "redirect" not in low and "location" not in low:
                continue
            for h in _HOSTPAT.findall(out):
                h = h.rstrip(".").lower()
                if "." in h and not re.fullmatch(r"[0-9.]+", h):
                    hosts.add(h)
        return hosts

    def _fuzz_domains(self, redirect_hosts):
        """Brute edilecek üst domainler (redirect host'ların parent'ı + hedef)."""
        doms = []
        seen = set()

        def add(d):
            if d and "." in d and not re.fullmatch(r"[0-9.]+", d) and d not in seen:
                seen.add(d)
                doms.append(d)

        for h in redirect_hosts:
            add(_parent(h))
        t = self.target
        if not re.fullmatch(r"[0-9.]+", t) and not t.startswith("http"):
            add(t if t.count(".") >= 1 else t)
        return doms

    def _web_endpoint(self):
        """Host-header isteği atılacak http:// origin (taranan IP:port)."""
        for u in self.ctx.get("web_targets", []) or []:
            if u.startswith("http://"):
                m = re.match(r"^(http://[^/]+)", u)
                if m:
                    return m.group(1)
        t = self.target
        if t.startswith("http://"):
            return re.match(r"^(http://[^/]+)", t).group(1)
        if re.fullmatch(r"[0-9.]+", t):
            return "http://" + t
        return None

    def _probe(self, endpoint, host, timeout):
        """endpoint'e Host:host ile GET; (status, length, server, title, tech)."""
        req = urllib.request.Request(endpoint + "/",
                                     headers={"Host": host,
                                              "User-Agent": "skopos-vhost/1.0"})
        status = length = None
        server = title = ""
        headers = {}
        body = ""
        try:
            with self._opener().open(req, timeout=timeout) as resp:
                status = getattr(resp, "status", resp.getcode())
                headers = {k.lower(): v for k, v in resp.headers.items()}
                server = resp.headers.get("Server", "") or ""
                raw = resp.read(16384)
                body = raw.decode("utf-8", "replace")
                length = len(raw)
        except urllib.error.HTTPError as exc:
            status = exc.code
            try:
                headers = {k.lower(): v for k, v in exc.headers.items()}
                server = exc.headers.get("Server", "") or ""
                body = exc.read(16384).decode("utf-8", "replace")
                length = len(body)
            except Exception:
                length = 0
        except (urllib.error.URLError, ssl.SSLError, OSError, ValueError):
            return None

        m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        if m:
            title = re.sub(r"\s+", " ", m.group(1)).strip()[:80]
        tech = fingerprint.detect(headers, server, body)[:6]
        return {"status": status, "length": length,
                "server": server.strip()[:60], "title": title, "tech": tech}

    def _fetch_body(self, endpoint, path, timeout):
        """endpoint+path için düz GET (Host override yok); gövde metni döndürür."""
        req = urllib.request.Request(endpoint + path,
                                     headers={"User-Agent": "skopos-vhost/1.0"})
        try:
            with self._opener().open(req, timeout=timeout) as resp:
                return resp.read(65536).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            try:
                return exc.read(65536).decode("utf-8", "replace")
            except Exception:
                return ""
        except (urllib.error.URLError, ssl.SSLError, OSError, ValueError):
            return ""

    def _harvest_hosts(self, endpoint):
        """Web kök içeriğinden (HTML/JS) iç/lab host adlarını hasat eder.
        Örn. sayfanın JS'inde geçen http://fsn.failstation.htb → vhost adayı.
        Google fonts gibi public adlar (.com) elenir."""
        timeout = float(self.pcfg.get("timeout", 6) or 6)
        hosts = set()
        for path in ("/", "/index.html", "/robots.txt"):
            body = self._fetch_body(endpoint, path, timeout)
            if not body:
                continue
            for h in _HOSTPAT.findall(body):
                h = h.rstrip(".").lower().split(":")[0]
                if _is_lab_host(h):
                    hosts.add(h)
        return hosts

    def _wordlist(self):
        try:
            with open(_BUNDLED, encoding="utf-8") as fh:
                words = [w.strip() for w in fh if w.strip() and not w.startswith("#")]
        except OSError:
            words = ["api", "db", "dev", "admin", "internal", "staging", "test"]
        cap = int(self.pcfg.get("max_words", 0) or 0)
        return words[:cap] if cap else words

    def native_run(self):
        endpoint = self._web_endpoint()
        if not endpoint:
            utils.info("vhost: Host-header isteği için http web adresi yok, atlanıyor.")
            return
        redirect_hosts = self._redirect_hosts()
        content_hosts = self._harvest_hosts(endpoint)
        seed_hosts = redirect_hosts | content_hosts
        fuzz_domains = self._fuzz_domains(seed_hosts)
        if not fuzz_domains:
            utils.info("vhost: brute için üst domain yok (redirect/içerik vhost "
                       "ya da domain hedef gerekir), atlanıyor.")
            # yine de doğrulanmış host'lar varsa onları probe et
            if not seed_hosts:
                return

        timeout = float(self.pcfg.get("timeout", 6) or 6)
        threads = int(self.pcfg.get("threads", 30) or 30)
        words = self._wordlist()

        found = {}   # host -> probe sonucu
        # 1) redirect + içerik-hasadı host'larını doğrulanmış kabul et
        for h in seed_hosts:
            r = self._probe(endpoint, h, timeout)
            if r:
                found[h] = r

        # 2) her üst domain üzerinde brute
        for dom in fuzz_domains:
            base = self._probe(endpoint, "zzqzznope-skopos." + dom, timeout)
            base_sig = (base["status"], base["length"]) if base else (None, None)
            candidates = [w + "." + dom for w in words]

            def check(host):
                r = self._probe(endpoint, host, timeout)
                if not r:
                    return None
                if (r["status"], r["length"]) != base_sig:
                    return host, r
                return None

            with ThreadPoolExecutor(max_workers=max(1, threads)) as pool:
                for res in pool.map(check, candidates):
                    if res:
                        host, r = res
                        found.setdefault(host, r)

        if not found:
            utils.info("vhost: ek sanal host bulunamadı.")
            return

        vhosts = []
        log = ["# skopos vhost — keşfedilen sanal hostlar", ""]
        for host in sorted(found):
            r = found[host]
            label = host.split(".")[0]
            interesting = bool(_INTERESTING.match(label))
            entry = {"host": host, "endpoint": endpoint, "status": r["status"],
                     "length": r["length"], "server": r["server"],
                     "title": r["title"], "tech": r["tech"],
                     "interesting": interesting,
                     "source": ("redirect" if host in redirect_hosts
                                else "content" if host in content_hosts else "brute")}
            vhosts.append(entry)
            flag = " *" if interesting else ""
            tech = (" [" + ", ".join(r["tech"]) + "]") if r["tech"] else ""
            log.append(f"  [{r['status']}] {host}{tech}  "
                       f"{('— ' + r['title']) if r['title'] else ''}{flag}".rstrip())

        self.ctx["vhosts"] = vhosts
        self.write_log("vhost", "\n".join(log) + "\n")

        inter = [v for v in vhosts if v["interesting"]]
        utils.good(f"vhost: {len(vhosts)} sanal host bulundu "
                   f"({len(inter)} ilginç).")
        for v in vhosts[:12]:
            tech = f"  [{', '.join(v['tech'])}]" if v["tech"] else ""
            star = " *" if v["interesting"] else ""
            utils.info(f"  [{v['status']}] {v['host']}{tech}{star}")
