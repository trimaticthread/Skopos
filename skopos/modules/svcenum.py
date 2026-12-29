"""
DB/servis-özel enum — pür-Python, harici araç gerektirmez.

fingerprint'in tespit ettiği servislerden veritabanı/yönetim arayüzü
olanlara (ClickHouse, Elasticsearch, phpMyAdmin...) servise özel kontrol
uygular:
  * no-auth erişim mümkün mü? (en kritik bulgu)
  * değilse sınırlı bir varsayılan/zayıf kimlik denemesi (bağlamsal + yaygın)
  * erişim sağlanırsa hızlı bir keşif (DB/tablo/kullanıcı listesi)

Vhost arkasındaki servisler Host başlığıyla yoklanır (DNS gerektirmez).
Kimlik denemesi profile bağlıdır: stealth=kapalı, normal/aggressive=açık,
'max_creds' ile sınırlanır. Yetkili lab/CTF kullanımı içindir.
"""

from __future__ import annotations

import base64
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request

from ..module_base import BaseModule, register
from .. import utils
from ..core import fingerprint

_DB_CATEGORIES = ("db", "db-admin")

# Yaygın zayıf parolalar (bağlamsal olanlar ayrıca eklenir)
_COMMON_PW = ["", "default", "password", "admin", "root", "toor", "changeme",
              "clickhouse", "elastic", "123456", "password123", "admin123",
              "Password1", "Welcome1", "P@ssw0rd", "secret", "test", "dev",
              "qwerty", "letmein"]


def _unverified_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


@register
class SvcEnumModule(BaseModule):
    name = "svcenum"
    description = "DB/servis-özel enum (no-auth + zayıf kimlik) — araç gerekmez"
    requires = []
    native = True

    def _opener(self):
        if getattr(self, "_op", None) is None:
            https = urllib.request.HTTPSHandler(context=_unverified_ctx())
            self._op = urllib.request.build_opener(_NoRedirect, https)
        return self._op

    def _web_endpoint(self):
        for u in self.ctx.get("web_targets", []) or []:
            if u.startswith("http://"):
                m = re.match(r"^(http://[^/]+)", u)
                if m:
                    return m.group(1)
        t = self.target
        if re.fullmatch(r"[0-9.]+", t):
            return "http://" + t
        if t.startswith("http://"):
            return re.match(r"^(http://[^/]+)", t).group(1)
        return None

    def _resolve(self, where, endpoint):
        """(base_url, host_header) — vhost ise Host başlığı, URL ise doğrudan."""
        if where.startswith(("http://", "https://")):
            m = re.match(r"^(https?://[^/]+)", where)
            return (m.group(1) if m else where), None
        # vhost adı
        return endpoint, where

    def _get(self, base, path, host=None, user=None, pw=None, timeout=6):
        headers = {"User-Agent": "skopos-svcenum/1.0"}
        if host:
            headers["Host"] = host
        if user is not None:
            tok = base64.b64encode(f"{user}:{pw or ''}".encode()).decode()
            headers["Authorization"] = "Basic " + tok
        req = urllib.request.Request(base + path, headers=headers)
        try:
            with self._opener().open(req, timeout=timeout) as resp:
                status = getattr(resp, "status", resp.getcode())
                return status, resp.read(65536).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            try:
                return exc.code, exc.read(65536).decode("utf-8", "replace")
            except Exception:
                return exc.code, ""
        except (urllib.error.URLError, ssl.SSLError, OSError, ValueError):
            return None, ""

    def _creds(self):
        """Bağlamsal + yaygın kimlik listesi (profile sınırlı)."""
        ctx_pw = []
        for dom in self._context_tokens():
            ctx_pw += [dom, dom + "123", dom.capitalize() + "123",
                       dom.capitalize() + "@123"]
        pws = []
        seen = set()
        for p in ctx_pw + _COMMON_PW:
            if p not in seen:
                seen.add(p)
                pws.append(p)
        cap = int(self.pcfg.get("max_creds", 25) or 25)
        return pws[:cap]

    def _context_tokens(self):
        toks = set()
        for v in self.ctx.get("vhosts", []) or []:
            for part in re.split(r"[.\-]", v.get("host", "")):
                if len(part) >= 3 and not part.isdigit() and part not in ("htb", "com", "net", "www"):
                    toks.add(part.lower())
        return list(toks)[:6]

    # ---- servise özel ----
    def _clickhouse(self, where, endpoint, timeout, users):
        base, host = self._resolve(where, endpoint)
        q = "/?query=" + urllib.parse.quote("SELECT 1")
        res = {"service": "ClickHouse", "where": where, "state": "", "detail": "",
               "cred": None, "data": []}
        status, body = self._get(base, q, host, timeout=timeout)
        if body.strip() == "1":
            res["state"] = "NO_AUTH"
            res["detail"] = "default kullanıcı parolasız erişilebilir!"
            self._clickhouse_dump(base, host, None, None, timeout, res)
            return res
        needs = ("REQUIRED_PASSWORD" in body or "Code: 194" in body
                 or status in (401, 403))
        if not needs:
            res["state"] = "UNKNOWN"
            res["detail"] = f"HTTP {status}: {body.strip()[:80]}"
            return res
        # kimlik denemesi
        if not self.pcfg.get("cred_spray", True):
            res["state"] = "AUTH"
            res["detail"] = "parola gerekiyor (cred_spray kapalı)"
            return res
        pws = self._creds()
        tried = 0
        for user in users:
            for pw in pws:
                tried += 1
                st, bd = self._get(base, q, host, user, pw, timeout)
                if bd.strip() == "1":
                    res["state"] = "CRACKED"
                    res["cred"] = f"{user}:{pw}"
                    res["detail"] = f"zayıf kimlik bulundu: {user}:{pw or '<boş>'}"
                    self._clickhouse_dump(base, host, user, pw, timeout, res)
                    return res
        res["state"] = "AUTH"
        res["detail"] = f"parola gerekiyor; {tried} kimlik denendi, bulunamadı"
        return res

    def _clickhouse_dump(self, base, host, user, pw, timeout, res):
        for label, sql in (("databases", "SHOW DATABASES"),
                           ("tables", "SELECT database||'.'||name FROM system.tables "
                                      "WHERE database NOT IN ('system','INFORMATION_SCHEMA',"
                                      "'information_schema') LIMIT 50"),
                           ("users", "SELECT name FROM system.users")):
            st, bd = self._get(base, "/?query=" + urllib.parse.quote(sql),
                               host, user, pw, timeout)
            if st == 200 and bd.strip():
                res["data"].append({"q": label,
                                    "rows": [r for r in bd.splitlines() if r.strip()][:50]})

    def _elastic(self, where, endpoint, timeout):
        base, host = self._resolve(where, endpoint)
        res = {"service": "Elasticsearch", "where": where, "state": "", "detail": "",
               "cred": None, "data": []}
        st, bd = self._get(base, "/_cat/indices?v", host, timeout=timeout)
        if st == 200:
            res["state"] = "NO_AUTH"
            res["detail"] = "kimliksiz /_cat/indices erişimi!"
            res["data"].append({"q": "indices",
                                "rows": [r for r in bd.splitlines() if r.strip()][:50]})
        elif st in (401, 403):
            res["state"] = "AUTH"
            res["detail"] = "kimlik gerekiyor"
        else:
            res["state"] = "UNKNOWN"
            res["detail"] = f"HTTP {st}"
        return res

    def native_run(self):
        endpoint = self._web_endpoint()
        services = fingerprint.services_from_assets(
            self.ctx.get("web_assets"), self.ctx.get("vhosts"))
        dbs = [s for s in services if s.get("category") in _DB_CATEGORIES]
        if not dbs:
            utils.info("svcenum: enum edilecek DB/servis yok.")
            return
        if not endpoint and not any(s["where"].startswith("http") for s in dbs):
            utils.info("svcenum: erişim noktası yok, atlanıyor.")
            return

        timeout = float(self.pcfg.get("timeout", 6) or 6)
        users = ["default"] + list(self.pcfg.get("extra_users", []) or [])
        results = []
        for s in dbs:
            svc, where = s["service"], s["where"]
            if svc == "ClickHouse":
                results.append(self._clickhouse(where, endpoint, timeout, users))
            elif svc == "Elasticsearch":
                results.append(self._elastic(where, endpoint, timeout))
            else:
                results.append({"service": svc, "where": where, "state": "MANUAL",
                                "detail": "varsayılan/zayıf kimlik elle dene",
                                "cred": None, "data": []})

        self.ctx["svc_enum"] = results

        log = ["# skopos svcenum — DB/servis enum", ""]
        for r in results:
            log.append(f"[{r['state']}] {r['service']} @ {r['where']} — {r['detail']}")
            if r.get("cred"):
                log.append(f"    KİMLİK: {r['cred']}")
            for d in r.get("data", []):
                log.append(f"    {d['q']}: " + ", ".join(d["rows"][:20]))
        self.write_log("svcenum", "\n".join(log) + "\n")

        for r in results:
            mark = {"NO_AUTH": utils.good, "CRACKED": utils.good,
                    "AUTH": utils.warn, "MANUAL": utils.info,
                    "UNKNOWN": utils.info}.get(r["state"], utils.info)
            mark(f"svcenum: [{r['state']}] {r['service']} @ {r['where']} — {r['detail']}")
            if r.get("cred"):
                utils.good(f"    → KİMLİK: {r['cred']}")
            for d in r.get("data", []):
                utils.info(f"    {d['q']}: " + ", ".join(d["rows"][:10]))
