"""reachability modülü testleri (gerçek yerel soket ile)."""

import socket
import threading
import unittest

from skopos.core import reachability as R


class HostOfTest(unittest.TestCase):
    def test_plain_ip(self):
        self.assertEqual(R.host_of("10.10.10.5"), "10.10.10.5")

    def test_strips_scheme_and_path(self):
        self.assertEqual(R.host_of("http://example.com/admin"), "example.com")
        self.assertEqual(R.host_of("https://1.2.3.4:8443/x"), "1.2.3.4")

    def test_strips_host_port(self):
        self.assertEqual(R.host_of("example.com:8080"), "example.com")

    def test_ipv6_brackets(self):
        self.assertEqual(R.host_of("http://[dead:beef::1]:443/"), "dead:beef::1")

    def test_blank(self):
        self.assertEqual(R.host_of(""), "")


class TcpProbeTest(unittest.TestCase):
    def setUp(self):
        # Rastgele boş bir porta dinleyen bir soket aç.
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(5)
        self.port = self.srv.getsockname()[1]
        self._stop = False

        def _accept():
            self.srv.settimeout(0.5)
            while not self._stop:
                try:
                    c, _ = self.srv.accept()
                    c.close()
                except (socket.timeout, OSError):
                    continue

        self.t = threading.Thread(target=_accept, daemon=True)
        self.t.start()

    def tearDown(self):
        self._stop = True
        try:
            self.srv.close()
        except OSError:
            pass

    def test_open_port_detected(self):
        self.assertTrue(R.tcp_open("127.0.0.1", self.port, timeout=2))

    def test_closed_port_not_detected(self):
        # Hiçbir şeyin dinlemediği bir port kapalı görünmeli. 1 numaralı port
        # normal bir kullanıcı olarak bağlanılamaz (ayrıcalıklı + dinleyicisiz).
        self.assertFalse(R.tcp_open("127.0.0.1", 1, timeout=1))

    def test_probe_returns_open_port(self):
        found = R.probe("127.0.0.1", ports=[self.port, 1], timeout=1)
        self.assertIn(self.port, found)

    def test_wait_reachable_true_fast(self):
        ok, found, waited = R.wait_reachable(
            "127.0.0.1", ports=[self.port], timeout=1, wait=0)
        self.assertTrue(ok)
        self.assertEqual(found, [self.port])

    def test_wait_reachable_false_no_wait(self):
        ok, found, waited = R.wait_reachable(
            "127.0.0.1", ports=[1], timeout=1, wait=0)
        self.assertFalse(ok)
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
