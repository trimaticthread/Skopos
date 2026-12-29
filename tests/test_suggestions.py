"""findings.build_suggestions ve resources gömülü-wordlist fallback testleri."""

import os
import unittest

from skopos import findings, resources


class VhostSuggestionTest(unittest.TestCase):
    def _summary(self, **extra):
        base = {"target": "10.129.1.1", "open_ports": [], "web_assets": [],
                "scripts": []}
        base.update(extra)
        return base

    def test_vhost_extracted_from_redirect(self):
        summary = self._summary(scripts=[
            {"port": 80, "id": "http-title",
             "output": "Did not follow redirect to http://api.htb-airport.htb/"},
        ])
        s = findings.build_suggestions(summary)
        texts = " ".join(x["text"] for x in s)
        self.assertIn("api.htb-airport.htb", texts)
        self.assertIn("/etc/hosts", " ".join(x.get("cmd", "") for x in s))

    def test_target_ip_not_treated_as_vhost(self):
        summary = self._summary(scripts=[
            {"port": 80, "id": "http-title",
             "output": "redirect to http://10.129.1.1/login"},
        ])
        s = findings.build_suggestions(summary)
        self.assertNotIn("Vhost", " ".join(x["text"] for x in s))

    def test_no_redirect_no_vhost(self):
        summary = self._summary(scripts=[
            {"port": 80, "id": "http-title", "output": "Welcome to nginx"},
        ])
        s = findings.build_suggestions(summary)
        self.assertNotIn("Vhost", " ".join(x["text"] for x in s))

    def test_fastapi_detected_from_uvicorn(self):
        summary = self._summary(web_assets=[
            {"host": "10.129.1.1", "port": 8081,
             "url": "http://10.129.1.1:8081", "tech": ["Uvicorn"], "server": ""},
        ])
        s = findings.build_suggestions(summary)
        joined = " ".join(x["text"] for x in s)
        cmds = " ".join(x.get("cmd", "") for x in s)
        self.assertIn("FastAPI", joined)
        self.assertIn("openapi.json", cmds)

    def test_plain_web_no_fastapi(self):
        summary = self._summary(web_assets=[
            {"host": "10.129.1.1", "port": 80, "url": "http://10.129.1.1:80",
             "tech": ["nginx"], "server": "nginx"},
        ])
        s = findings.build_suggestions(summary)
        self.assertNotIn("FastAPI", " ".join(x["text"] for x in s))


class BundledWordlistTest(unittest.TestCase):
    def test_bundled_fallback_when_nothing_else(self):
        cfg = {
            "wordlists": {"dir": {"medium": "/nonexistent/path/does-not-exist.txt"}},
            "wordlist_sources": {},
        }
        path = resources.resolve_wordlist(cfg, "dir", "medium",
                                          auto_fetch=False, confirm=False)
        self.assertIsNotNone(path)
        self.assertTrue(os.path.exists(path),
                        f"gömülü wordlist bulunamadı: {path}")
        self.assertTrue(path.endswith("dir_common.txt"))

    def test_bundled_has_api_paths(self):
        cfg = {"wordlists": {}, "wordlist_sources": {}}
        path = resources.resolve_wordlist(cfg, "dir", "medium",
                                          auto_fetch=False, confirm=False)
        with open(path, encoding="utf-8") as fh:
            body = fh.read()
        self.assertIn("openapi.json", body)
        self.assertIn("docs", body)


if __name__ == "__main__":
    unittest.main()
