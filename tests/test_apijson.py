"""apienum spec'siz JSON API tespiti + findings entegrasyonu (ağsız)."""

import unittest

from skopos.modules.apienum import ApiEnumModule, _API_PROBE
from skopos import findings


class DetectJsonApiTest(unittest.TestCase):
    def test_probe_list_has_common_bases(self):
        self.assertIn("/api/me", _API_PROBE)
        self.assertIn("/api", _API_PROBE)
        self.assertIn("/graphql", _API_PROBE)

    def test_detects_json_from_error_body(self):
        m = ApiEnumModule("http://t", {}, {}, {})
        # _fetch'i taklit et: /api/me -> 401 JSON hata gövdesi
        responses = {
            "http://t/api/me": (401, "application/json", '{"error":"Not signed in."}'),
        }
        m._fetch = lambda url, timeout: responses.get(url, (404, "text/plain", "nope"))
        hits = m._detect_json_api("http://t", 5)
        self.assertTrue(any(h["path"] == "/api/me" and h["status"] == 401 for h in hits))

    def test_ignores_non_json(self):
        m = ApiEnumModule("http://t", {}, {}, {})
        m._fetch = lambda url, timeout: (404, "text/html", "<html>no</html>")
        self.assertEqual(m._detect_json_api("http://t", 5), [])


class FindingsJsonApiTest(unittest.TestCase):
    def test_suggestion_present(self):
        summary = {"target": "t", "open_ports": [], "web_assets": [], "scripts": [],
                   "api_json": [{"base": "http://t", "path": "/api/me",
                                 "status": 401, "snippet": "{\"error\":...}"}]}
        s = findings.build_suggestions(summary)
        text = " ".join(x["text"] for x in s)
        cmds = " ".join(x.get("cmd", "") for x in s)
        self.assertIn("JSON API tespit", text)
        self.assertIn("/api/FUZZ", cmds)


if __name__ == "__main__":
    unittest.main()
