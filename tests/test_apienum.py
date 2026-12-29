"""apienum OpenAPI parse + findings entegrasyon testleri (ağ gerektirmez)."""

import unittest

from skopos.modules.apienum import ApiEnumModule
from skopos import findings

SPEC = {
    "openapi": "3.1.0",
    "info": {"title": "AIDX flight-leg ingest", "version": "0.1.0"},
    "paths": {
        "/": {"get": {"summary": "Root"}},
        "/health": {"get": {"summary": "Health"}},
        "/feeds/aidx": {"post": {"summary": "Ingest", "requestBody": {"content": {}}}},
        "/admin/users": {"get": {"summary": "List users"}},
    },
}


class ParseTest(unittest.TestCase):
    def _mod(self):
        return ApiEnumModule("http://t", {}, {}, {})

    def test_counts_and_title(self):
        title, ver, eps = self._mod()._parse_openapi(SPEC, "http://t")
        self.assertEqual(title, "AIDX flight-leg ingest")
        self.assertEqual(ver, "0.1.0")
        self.assertEqual(len(eps), 4)

    def test_ingest_flagged_interesting(self):
        _, _, eps = self._mod()._parse_openapi(SPEC, "http://t")
        ing = [e for e in eps if e["path"] == "/feeds/aidx"][0]
        self.assertTrue(ing["interesting"])
        self.assertEqual(ing["method"], "POST")
        self.assertTrue(ing["has_body"])
        self.assertEqual(ing["url"], "http://t/feeds/aidx")

    def test_admin_get_flagged(self):
        _, _, eps = self._mod()._parse_openapi(SPEC, "http://t")
        adm = [e for e in eps if e["path"] == "/admin/users"][0]
        self.assertTrue(adm["interesting"])  # 'admin'/'user' hassas yol

    def test_plain_get_not_interesting(self):
        _, _, eps = self._mod()._parse_openapi(SPEC, "http://t")
        root = [e for e in eps if e["path"] == "/"][0]
        health = [e for e in eps if e["path"] == "/health"][0]
        self.assertFalse(root["interesting"])
        self.assertFalse(health["interesting"])

    def test_empty_spec(self):
        _, _, eps = self._mod()._parse_openapi({"paths": {}}, "http://t")
        self.assertEqual(eps, [])


class SuggestionIntegrationTest(unittest.TestCase):
    def test_interesting_endpoint_becomes_suggestion(self):
        summary = {
            "target": "t", "open_ports": [], "web_assets": [], "scripts": [],
            "api_endpoints": [{
                "method": "POST", "path": "/feeds/aidx",
                "url": "http://t/feeds/aidx", "summary": "Ingest",
                "has_body": True, "interesting": True}],
        }
        s = findings.build_suggestions(summary)
        text = " ".join(x["text"] for x in s)
        cmds = " ".join(x.get("cmd", "") for x in s)
        self.assertIn("/feeds/aidx", text)
        self.assertIn("curl", cmds)


if __name__ == "__main__":
    unittest.main()
