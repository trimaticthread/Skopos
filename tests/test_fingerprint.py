"""core.fingerprint — servis tespiti + kategori testleri (ağ gerektirmez)."""

import unittest

from skopos.core import fingerprint as fp


class DetectTest(unittest.TestCase):
    def test_clickhouse_via_header(self):
        svc = fp.detect({"x-clickhouse-exception-tag": "abc"},
                        "nginx/1.24.0 (Ubuntu)", "Ok.")
        self.assertIn("ClickHouse", svc)
        self.assertIn("nginx", svc)

    def test_uvicorn_via_server(self):
        self.assertIn("Uvicorn", fp.detect({}, "uvicorn", ""))

    def test_grafana_via_body(self):
        self.assertIn("Grafana", fp.detect({}, "", "<title>Grafana</title>"))

    def test_phpmyadmin_via_cookie(self):
        svc = fp.detect({"set-cookie": "phpMyAdmin=xyz; path=/"}, "", "")
        self.assertIn("phpMyAdmin", svc)

    def test_dedup(self):
        svc = fp.detect({"server": "nginx"}, "nginx", "nginx welcome page")
        self.assertEqual(svc.count("nginx"), 1)

    def test_empty(self):
        self.assertEqual(fp.detect({}, "", ""), [])


class CategoryTest(unittest.TestCase):
    def test_known(self):
        self.assertEqual(fp.categorize("ClickHouse"), "db")
        self.assertEqual(fp.categorize("phpMyAdmin"), "db-admin")
        self.assertEqual(fp.categorize("Grafana"), "monitor")
        self.assertEqual(fp.categorize("Uvicorn"), "web-api")
        self.assertEqual(fp.categorize("Kafka/Redpanda"), "broker")

    def test_unknown(self):
        self.assertEqual(fp.categorize("SomethingElse"), "")


class ServicesFromAssetsTest(unittest.TestCase):
    def test_aggregate_and_categorize(self):
        wa = [{"url": "http://t:8081", "tech": ["Uvicorn"]}]
        vh = [{"host": "db.x.htb", "tech": ["ClickHouse", "nginx"]}]
        s = fp.services_from_assets(wa, vh)
        triples = {(x["service"], x["category"], x["where"]) for x in s}
        self.assertIn(("ClickHouse", "db", "db.x.htb"), triples)
        self.assertIn(("Uvicorn", "web-api", "http://t:8081"), triples)
        self.assertIn(("nginx", "web-server", "db.x.htb"), triples)

    def test_dedup_pairs(self):
        wa = [{"url": "http://t", "tech": ["nginx"]},
              {"url": "http://t", "tech": ["nginx"]}]
        s = fp.services_from_assets(wa, [])
        self.assertEqual(len(s), 1)


if __name__ == "__main__":
    unittest.main()
