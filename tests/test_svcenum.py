"""svcenum yardımcıları + findings entegrasyonu (ağ gerektirmez)."""

import unittest

from skopos.modules.svcenum import SvcEnumModule
from skopos import findings


class HelperTest(unittest.TestCase):
    def _m(self, pcfg=None, ctx=None):
        return SvcEnumModule("10.129.1.1", pcfg or {}, {}, ctx or {})

    def test_resolve_vhost(self):
        base, host = self._m()._resolve("db.x.htb", "http://10.129.1.1")
        self.assertEqual(base, "http://10.129.1.1")
        self.assertEqual(host, "db.x.htb")

    def test_resolve_url(self):
        base, host = self._m()._resolve("http://10.129.1.1:8123/foo", "http://10.129.1.1")
        self.assertEqual(base, "http://10.129.1.1:8123")
        self.assertIsNone(host)

    def test_context_tokens(self):
        m = self._m(ctx={"vhosts": [{"host": "db.htb-airport.htb"}]})
        toks = m._context_tokens()
        self.assertIn("airport", toks)
        self.assertNotIn("htb", toks)

    def test_creds_capped(self):
        m = self._m({"max_creds": 5}, {"vhosts": [{"host": "db.htb-airport.htb"}]})
        self.assertEqual(len(m._creds()), 5)

    def test_creds_has_common(self):
        self.assertIn("default", self._m()._creds())

    def test_web_endpoint_from_ip(self):
        self.assertEqual(self._m()._web_endpoint(), "http://10.129.1.1")


class FindingsTest(unittest.TestCase):
    def _summary(self, svc_enum):
        return {"target": "t", "open_ports": [], "web_assets": [], "scripts": [],
                "svc_enum": svc_enum}

    def test_cracked_is_top_suggestion(self):
        s = findings.build_suggestions(self._summary([
            {"service": "ClickHouse", "where": "db.x.htb", "state": "CRACKED",
             "cred": "default:weak", "data": []}]))
        self.assertIn("ZAYIF KİMLİK", s[0]["text"])
        self.assertIn("default:weak", s[0]["text"])

    def test_no_auth_is_top_suggestion(self):
        s = findings.build_suggestions(self._summary([
            {"service": "Elasticsearch", "where": "http://t:9200", "state": "NO_AUTH",
             "cred": None, "data": []}]))
        self.assertIn("KİMLİKSİZ AÇIK", s[0]["text"])

    def test_auth_state_no_top_suggestion(self):
        s = findings.build_suggestions(self._summary([
            {"service": "ClickHouse", "where": "db.x.htb", "state": "AUTH",
             "cred": None, "data": []}]))
        self.assertNotIn("ZAYIF KİMLİK", " ".join(x["text"] for x in s))


if __name__ == "__main__":
    unittest.main()
