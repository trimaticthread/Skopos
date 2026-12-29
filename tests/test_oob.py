"""core.oob — callback IP, ufw tespiti, dinleyici, preflight (loopback ile)."""

import unittest
import urllib.request

from skopos.core import oob


class PickIpTest(unittest.TestCase):
    def test_loopback(self):
        self.assertEqual(oob.pick_callback_ip("127.0.0.1"), "127.0.0.1")

    def test_returns_str(self):
        self.assertIsInstance(oob.pick_callback_ip("8.8.8.8"), str)


class UfwTest(unittest.TestCase):
    def test_returns_bool(self):
        self.assertIn(oob.ufw_active(), (True, False))


class ListenerTest(unittest.TestCase):
    def test_callback_recorded(self):
        lis = oob.OOBListener(bind="127.0.0.1").start()
        try:
            url = lis.url("TOK123", ip="127.0.0.1")
            urllib.request.urlopen(url, timeout=3).read()
            self.assertTrue(lis.hits("TOK123"))
            self.assertFalse(lis.hits("NOPE"))
            self.assertEqual(lis.hits("TOK123")[0]["method"], "GET")
        finally:
            lis.stop()

    def test_port_assigned(self):
        lis = oob.OOBListener(bind="127.0.0.1").start()
        try:
            self.assertGreater(lis.port, 0)
        finally:
            lis.stop()


class PreflightTest(unittest.TestCase):
    def test_keys(self):
        pf = oob.preflight("127.0.0.1", port=8000)
        self.assertEqual(pf["callback_ip"], "127.0.0.1")
        self.assertEqual(pf["port"], 8000)
        self.assertIn("ufw_active", pf)


if __name__ == "__main__":
    unittest.main()
