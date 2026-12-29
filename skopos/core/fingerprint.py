"""
Servis parmak-izi: HTTP header + gövde imzalarından teknoloji/servis tespiti.

Tek bir yerde toplanmış imza tabloları; probe ve vhost modülleri burayı
kullanır (tutarlı ve zengin tespit). Her servis bir kategoriye eşlenir
(db, broker, monitor, ci, auth, storage, web-api...) — böylece DB-özel enum
gibi sonraki adımlar "bu bir veritabanı" diye karar verebilir.

Sadece stdlib (re). Ek bağımlılık yok.
"""

import re

# header ADI içinde geçerse -> servis (substring, küçük harf)
_HEADER_NAME = {
    "x-clickhouse": "ClickHouse",
    "x-elastic-product": "Elasticsearch",
    "x-kibana": "Kibana",
    "x-influxdb-version": "InfluxDB",
    "x-grafana": "Grafana",
    "x-jenkins": "Jenkins",
    "x-gitlab": "GitLab",
    "x-kong": "Kong",
    "x-minio": "MinIO",
    "x-vault": "Vault",
    "x-consul": "Consul",
    "x-prometheus": "Prometheus",
    "x-druid": "Druid",
}
# belirli header DEĞERİ regex -> servis  (header adı, regex, servis)
_HEADER_VALUE = [
    ("server", re.compile(r"uvicorn", re.I), "Uvicorn"),
    ("server", re.compile(r"gunicorn", re.I), "Gunicorn"),
    ("server", re.compile(r"werkzeug", re.I), "Werkzeug/Flask"),
    ("server", re.compile(r"nginx", re.I), "nginx"),
    ("server", re.compile(r"apache(?!-coyote)", re.I), "Apache"),
    ("server", re.compile(r"apache-coyote|coyote", re.I), "Tomcat"),
    ("server", re.compile(r"\bIIS\b|microsoft-iis", re.I), "IIS"),
    ("server", re.compile(r"clickhouse", re.I), "ClickHouse"),
    ("server", re.compile(r"kestrel", re.I), "Kestrel/.NET"),
    ("server", re.compile(r"\benvoy\b", re.I), "Envoy"),
    ("www-authenticate", re.compile(r"kibana", re.I), "Kibana"),
    ("set-cookie", re.compile(r"grafana_sess", re.I), "Grafana"),
    ("set-cookie", re.compile(r"JSESSIONID", re.I), "Java/Servlet"),
    ("set-cookie", re.compile(r"phpMyAdmin|pma_", re.I), "phpMyAdmin"),
    ("x-powered-by", re.compile(r"express", re.I), "Express"),
    ("x-powered-by", re.compile(r"php", re.I), "PHP"),
    ("x-powered-by", re.compile(r"asp\.net", re.I), "ASP.NET"),
]
# gövde regex -> servis
_BODY = [
    (re.compile(r"ClickHouse", re.I), "ClickHouse"),
    (re.compile(r"You Know, for Search|\"lucene_version\"", re.I), "Elasticsearch"),
    (re.compile(r"RabbitMQ Management", re.I), "RabbitMQ"),
    (re.compile(r"Redpanda|Kafka", re.I), "Kafka/Redpanda"),
    (re.compile(r"phpMyAdmin", re.I), "phpMyAdmin"),
    (re.compile(r"\bAdminer\b", re.I), "Adminer"),
    (re.compile(r"Jenkins", re.I), "Jenkins"),
    (re.compile(r"GitLab", re.I), "GitLab"),
    (re.compile(r"Gitea", re.I), "Gitea"),
    (re.compile(r"swagger-ui|Swagger UI", re.I), "Swagger UI"),
    (re.compile(r"\bReDoc\b|redoc", re.I), "ReDoc"),
    (re.compile(r"Keycloak", re.I), "Keycloak"),
    (re.compile(r"MinIO", re.I), "MinIO"),
    (re.compile(r"HashiCorp Vault", re.I), "Vault"),
    (re.compile(r"Prometheus Time Series|prometheus", re.I), "Prometheus"),
    (re.compile(r"Grafana", re.I), "Grafana"),
    (re.compile(r"Kibana", re.I), "Kibana"),
    (re.compile(r"wp-content|WordPress", re.I), "WordPress"),
    (re.compile(r"Drupal", re.I), "Drupal"),
    (re.compile(r"Joomla", re.I), "Joomla"),
]
# server+body içinde kelime-sınırıyla aranan basit anahtarlar
_KEYWORDS = ("Django", "Flask", "Tomcat", "Jetty", "Next.js", "Nuxt",
             "Laravel", "Spring", "FastAPI", "Starlette")

# servis -> kategori
_CATEGORY = {
    "ClickHouse": "db", "Elasticsearch": "db", "InfluxDB": "db", "Druid": "db",
    "phpMyAdmin": "db-admin", "Adminer": "db-admin",
    "Kafka/Redpanda": "broker", "RabbitMQ": "broker",
    "Grafana": "monitor", "Kibana": "monitor", "Prometheus": "monitor",
    "Jenkins": "ci", "GitLab": "vcs", "Gitea": "vcs",
    "Keycloak": "auth", "Vault": "secrets",
    "MinIO": "storage",
    "Uvicorn": "web-api", "Gunicorn": "web-api", "Werkzeug/Flask": "web-api",
    "Express": "web-api", "FastAPI": "web-api", "Starlette": "web-api",
    "Kong": "gateway", "Envoy": "gateway",
    "nginx": "web-server", "Apache": "web-server", "IIS": "web-server",
    "Tomcat": "web-server", "Jetty": "web-server", "Kestrel/.NET": "web-server",
    "Swagger UI": "api-docs", "ReDoc": "api-docs",
    "WordPress": "cms", "Drupal": "cms", "Joomla": "cms",
}


def detect(headers, server="", body=""):
    """headers: dict, server: str, body: str -> benzersiz servis adı listesi."""
    hl = {str(k).lower(): (v or "") for k, v in (headers or {}).items()}
    if server and "server" not in hl:
        hl["server"] = server
    found, seen = [], set()

    def add(s):
        if s and s.lower() not in seen:
            seen.add(s.lower())
            found.append(s)

    for frag, svc in _HEADER_NAME.items():
        if any(frag in k for k in hl):
            add(svc)
    for hname, rx, svc in _HEADER_VALUE:
        if rx.search(hl.get(hname, "")):
            add(svc)
    blob = (server or "") + "\n" + (body or "")
    for rx, svc in _BODY:
        if rx.search(blob):
            add(svc)
    for kw in _KEYWORDS:
        if re.search(r"\b" + re.escape(kw) + r"\b", blob, re.I):
            add(kw)
    return found


def categorize(service):
    """Servis adını kategoriye eşler ('' = bilinmeyen)."""
    return _CATEGORY.get(service, "")


def services_from_assets(web_assets, vhosts):
    """
    web_assets + vhosts'un tech listelerinden kategorili, deduplike servis
    listesi üretir: [{"where": url/host, "service": ad, "category": kat}].
    """
    out, seen = [], set()

    def push(where, svc):
        key = (where, svc)
        if not svc or key in seen:
            return
        seen.add(key)
        out.append({"where": where, "service": svc, "category": categorize(svc)})

    for wa in web_assets or []:
        where = wa.get("url") or wa.get("host") or ""
        for svc in wa.get("tech") or []:
            push(where, svc)
    for v in vhosts or []:
        for svc in v.get("tech") or []:
            push(v.get("host", ""), svc)
    return out
