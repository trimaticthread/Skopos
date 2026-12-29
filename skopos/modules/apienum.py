"""
API uç nokta keşfi (OpenAPI/Swagger) — pür-Python, harici araç gerektirmez.

Amaç: keşfedilen canlı web adreslerinde bir makine-okur API şeması
(OpenAPI/Swagger) var mı diye bakar; varsa TÜM uç noktaları (metod + yol +
özet) çıkarır ve "ilginç" olanları (ingest/upload/auth/admin/query...)
işaretler. Böylece FastAPI/Flask/Spring gibi API'lerde saldırı yüzeyi
elle /docs gezmeden otomatik önümüze gelir.

Zincirdeki yeri: web hedefleri belli olduktan sonra (probe/web'den sonra),
nuclei'den önce. Yalnızca stdlib (urllib + json) kullanır.
"""

from __future__ import annotations

import json
import re
import ssl
import urllib.error
import urllib.request

from ..module_base import BaseModule, register
from .. import utils

# Makine-okur API şeması aranan yollar (öncelik sırasıyla)
_SPEC_PATHS = [
    "/openapi.json", "/api/openapi.json", "/v3/api-docs", "/v2/api-docs",
    "/swagger.json", "/swagger/v1/swagger.json", "/api-docs", "/api/swagger.json",
]
# İnsan-okur API dokümanı (şema yoksa en azından varlığını raporla)
_DOC_PATHS = ["/docs", "/redoc", "/swagger-ui.html", "/swagger", "/api/docs"]

# Yol/özet içinde "ilginç" (foothold açısından değerli) sayılan izler
_INTERESTING = re.compile(
    r"(ingest|upload|import|export|file|read|write|exec|run|cmd|command|"
    r"admin|internal|debug|config|token|auth|login|register|user|account|"
    r"password|reset|secret|key|query|search|sql|proxy|fetch|url|ssrf|xml|"
    r"download|backup|graphql)", re.I)

_WRITE_METHODS = {"post", "put", "patch", "delete"}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """3xx izleme yok: spec tam o URL'de mi diye bakariz. Boylece :80 -> vhost
    yonlendirmesinde cozulemeyen .htb adi icin DNS kilidi olusmaz."""
    def redirect_request(self, *args, **kwargs):
        return None


def _unverified_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


@register
class ApiEnumModule(BaseModule):
    name = "apienum"
    description = "API uç nokta keşfi (OpenAPI/Swagger) — araç gerekmez"
    requires = []
    native = True

    def _bases(self):
        """Benzersiz origin (scheme://host:port) listesi — web hedeflerinden."""
        seen, bases = set(), []

        def add(u):
            if not u:
                return
            m = re.match(r"^(https?://[^/]+)", u)
            if not m:
                return
            b = m.group(1)
            if b not in seen:
                seen.add(b)
                bases.append(b)

        for u in self.ctx.get("web_targets", []) or []:
            add(u)
        for wa in self.ctx.get("web_assets", []) or []:
            add(wa.get("url"))
        t = self.target
        if t.startswith(("http://", "https://")):
            add(t)
        elif not bases:
            add("http://" + t)

        max_bases = int(self.pcfg.get("max_bases", 20) or 20)
        return bases[:max_bases]

    def _opener(self):
        if getattr(self, "_op", None) is None:
            https = urllib.request.HTTPSHandler(context=_unverified_ctx())
            self._op = urllib.request.build_opener(_NoRedirect, https)
        return self._op

    def _fetch(self, url, timeout):
        """(status, content_type, body) döndürür; erişilemezse (None, '', '').
        Redirect İZLENMEZ: 3xx -> HTTPError(kod) olarak döner (spec yok sayılır)."""
        req = urllib.request.Request(url, headers={"User-Agent": "skopos-apienum/1.0"})
        try:
            with self._opener().open(req, timeout=timeout) as resp:
                status = getattr(resp, "status", resp.getcode())
                ctype = resp.headers.get("Content-Type", "") or ""
                body = resp.read(1048576).decode("utf-8", "replace")
                return status, ctype, body
        except urllib.error.HTTPError as exc:
            return exc.code, "", ""
        except (urllib.error.URLError, ssl.SSLError, OSError, ValueError):
            return None, "", ""

    def _parse_openapi(self, data, base):
        """OpenAPI/Swagger JSON'undan uç nokta listesi çıkarır."""
        info = data.get("info", {}) if isinstance(data, dict) else {}
        title = (info.get("title") or "").strip()[:80]
        version = str(info.get("version") or "").strip()[:20]
        paths = data.get("paths", {}) if isinstance(data, dict) else {}
        endpoints = []
        for path, item in (paths or {}).items():
            if not isinstance(item, dict):
                continue
            for method, op in item.items():
                if method.lower() not in ("get", "post", "put", "patch", "delete", "head", "options"):
                    continue
                op = op if isinstance(op, dict) else {}
                summ = (op.get("summary") or op.get("operationId") or "").strip()[:80]
                has_body = bool(op.get("requestBody"))
                hay = f"{path} {summ} {op.get('operationId','')}"
                interesting = bool(_INTERESTING.search(hay)
                                   or method.lower() in _WRITE_METHODS)
                endpoints.append({
                    "base": base,
                    "url": base + path,
                    "method": method.upper(),
                    "path": path,
                    "summary": summ,
                    "has_body": has_body,
                    "interesting": interesting,
                })
        return title, version, endpoints

    def native_run(self):
        bases = self._bases()
        if not bases:
            utils.info("apienum: taranacak web adresi yok.")
            return

        timeout = float(self.pcfg.get("timeout", 6) or 6)
        all_endpoints = []
        specs = []
        doc_only = []
        log_lines = []

        for base in bases:
            found_spec = False
            for sp in _SPEC_PATHS:
                status, ctype, body = self._fetch(base + sp, timeout)
                if status != 200 or not body:
                    continue
                looks_json = ("json" in ctype.lower()) or body.lstrip().startswith("{")
                if not looks_json:
                    continue
                try:
                    data = json.loads(body)
                except ValueError:
                    continue
                if not isinstance(data, dict) or "paths" not in data:
                    continue
                title, version, endpoints = self._parse_openapi(data, base)
                if not endpoints:
                    continue
                found_spec = True
                specs.append({"base": base, "spec_url": base + sp,
                              "title": title, "version": version,
                              "count": len(endpoints)})
                all_endpoints.extend(endpoints)
                log_lines.append(f"# {base}{sp}  ({title} {version})  {len(endpoints)} uc")
                for e in endpoints:
                    flag = " *" if e["interesting"] else ""
                    log_lines.append(f"  {e['method']:<6} {e['path']}"
                                     f"{('  — ' + e['summary']) if e['summary'] else ''}{flag}")
                break  # bu base için şema bulundu
            if not found_spec:
                # şema yok — insan-okur doküman var mı bak
                for dp in _DOC_PATHS:
                    status, _ctype, _body = self._fetch(base + dp, timeout)
                    if status == 200:
                        doc_only.append({"base": base, "doc_url": base + dp})
                        log_lines.append(f"# {base}{dp}  (API dokumani var, makine-okur sema yok)")
                        break

        if all_endpoints:
            self.ctx["api_endpoints"] = all_endpoints
        if specs:
            self.ctx["api_specs"] = specs
        if doc_only:
            self.ctx["api_docs"] = doc_only

        if log_lines:
            self.write_log("apienum", "# skopos apienum — API uc nokta kesfi\n"
                           "# (* = ilginc: yazma metodu ya da hassas yol)\n\n"
                           + "\n".join(log_lines) + "\n")

        # Terminal özeti
        if specs:
            total = len(all_endpoints)
            inter = sum(1 for e in all_endpoints if e["interesting"])
            utils.good(f"apienum: {len(specs)} API şeması, {total} uç ({inter} ilginç).")
            for e in [e for e in all_endpoints if e["interesting"]][:12]:
                utils.info(f"  {e['method']} {e['url']}"
                           f"{('  — ' + e['summary']) if e['summary'] else ''}")
        elif doc_only:
            utils.good(f"apienum: {len(doc_only)} API dokümanı bulundu "
                       f"(makine-okur şema yok).")
            for d in doc_only:
                utils.info(f"  {d['doc_url']}")
        else:
            utils.info("apienum: API şeması/dokümanı bulunamadı.")
