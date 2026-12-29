"""core.scope — kapsam koruması testleri."""

import unittest

from skopos.core import scope as sc


class ScopeTest(unittest.TestCase):
    def test_empty_allows_all(self):
        s = sc.Scope()
        self.assertTrue(s.is_empty())
        self.assertTrue(s.allows("1.2.3.4"))
        self.assertTrue(s.allows("anything.com"))

    def test_cidr(self):
        s = sc.Scope(["10.129.0.0/16"])
        self.assertFalse(s.is_empty())
        self.assertTrue(s.allows("10.129.247.123"))
        self.assertFalse(s.allows("10.10.14.21"))

    def test_single_ip(self):
        s = sc.Scope(["10.129.247.123"])
        self.assertTrue(s.allows("10.129.247.123"))
        self.assertFalse(s.allows("10.129.247.124"))

    def test_domain_and_subdomains(self):
        s = sc.Scope(["htb-airport.htb"])
        self.assertTrue(s.allows("htb-airport.htb"))
        self.assertTrue(s.allows("db.htb-airport.htb"))
        self.assertFalse(s.allows("evil.com"))

    def test_wildcard(self):
        s = sc.Scope(["*.example.com"])
        self.assertTrue(s.allows("api.example.com"))
        self.assertFalse(s.allows("example.org"))

    def test_strips_scheme_and_port(self):
        s = sc.Scope(["10.129.0.0/16"])
        self.assertTrue(s.allows("http://10.129.247.123:8081/feeds/aidx"))

    def test_load_entries(self):
        s = sc.load(entries=["10.0.0.0/8", "foo.htb"])
        self.assertTrue(s.allows("10.1.1.1"))
        self.assertTrue(s.allows("sub.foo.htb"))
        self.assertFalse(s.allows("11.1.1.1"))


if __name__ == "__main__":
    unittest.main()
