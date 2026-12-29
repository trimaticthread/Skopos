"""vhost modülü yardımcıları + findings entegrasyonu (ağ gerektirmez)."""

import unittest

from skopos.modules.vhost import VhostModule, _parent, _INTERESTING
from skopos import findings


class HelperTest(unittest.TestCase):
    def _mod(self, ctx=None, target="10.129.1.1"):
        return VhostModule(target, {}, {}, ctx or {})

    def test_parent(self):
        self.assertEqual(_parent("api.htb-airport.htb"), "htb-airport.htb")
        self.assertEqual(_parent("db.corp.example.com"), "corp.example.com")
        self.assertEqual(_parent("htb-airport.htb"), "htb-airport.htb")

    def test_redirect_hosts_from_nmap_title(self):
        ctx = {"scripts": [{"port": 80, "id": "http-title",
                            "output": "Did not follow redirect to http://api.htb-airport.htb/"}]}
        self.assertIn("api.htb-airport.htb", self._mod(ctx)._redirect_hosts())

    def test_redirect_hosts_ignores_ip(self):
        ctx = {"scripts": [{"output": "redirect to http://10.129.1.1/login"}]}
        self.assertEqual(self._mod(ctx)._redirect_hosts(), set())

    def test_redirect_hosts_ignores_nonredirect(self):
        ctx = {"scripts": [{"output": "Welcome to nginx at example.com"}]}
        self.assertEqual(self._mod(ctx)._redirect_hosts(), set())

    def test_fuzz_domains_from_redirect(self):
        doms = self._mod()._fuzz_domains({"api.htb-airport.htb"})
        self.assertIn("htb-airport.htb", doms)

    def test_interesting_classification(self):
        self.assertTrue(_INTERESTING.match("db"))
        self.assertTrue(_INTERESTING.match("admin"))
        self.assertTrue(_INTERESTING.match("console"))
        self.assertFalse(_INTERESTING.match("www"))
        self.assertFalse(_INTERESTING.match("images"))

    def test_web_endpoint_from_ip_target(self):
        self.assertEqual(self._mod()._web_endpoint(), "http://10.129.1.1")

    def test_web_endpoint_from_web_targets(self):
        m = self._mod({"web_targets": ["http://10.129.1.1:8081", "http://10.129.1.1:80"]})
        self.assertEqual(m._web_endpoint(), "http://10.129.1.1:8081")


class FindingsVhostTest(unittest.TestCase):
    def test_vhost_suggestion_from_module(self):
        summary = {"target": "10.129.1.1", "open_ports": [], "web_assets": [],
                   "scripts": [], "vhosts": [
                       {"host": "db.htb-airport.htb", "tech": ["ClickHouse"],
                        "interesting": True, "status": 200}]}
        s = findings.build_suggestions(summary)
        text = " ".join(x["text"] for x in s)
        cmds = " ".join(x.get("cmd", "") for x in s)
        self.assertIn("db.htb-airport.htb", text)
        self.assertIn("ClickHouse", text)
        self.assertIn("/etc/hosts", cmds)

    def test_vhost_fallback_to_redirect_when_no_module(self):
        summary = {"target": "10.129.1.1", "open_ports": [], "web_assets": [],
                   "scripts": [{"output": "redirect to http://api.htb-airport.htb/"}]}
        s = findings.build_suggestions(summary)
        self.assertIn("api.htb-airport.htb", " ".join(x["text"] for x in s))


if __name__ == "__main__":
    unittest.main()
