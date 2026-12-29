"""vhost içerik-hasadı: lab-host filtresi + gövdeden host çıkarımı (ağsız)."""

import unittest

from skopos.modules.vhost import _is_lab_host, _HOSTPAT


class LabHostTest(unittest.TestCase):
    def test_lab_tlds_accepted(self):
        self.assertTrue(_is_lab_host("fsn.failstation.htb"))
        self.assertTrue(_is_lab_host("failstation.htb"))
        self.assertTrue(_is_lab_host("db.corp.internal"))
        self.assertTrue(_is_lab_host("app.local"))

    def test_public_rejected(self):
        self.assertFalse(_is_lab_host("fonts.googleapis.com"))
        self.assertFalse(_is_lab_host("cdn.jsdelivr.net"))
        self.assertFalse(_is_lab_host("example.org"))

    def test_ip_and_bare_rejected(self):
        self.assertFalse(_is_lab_host("10.129.243.221"))
        self.assertFalse(_is_lab_host("localhost"))
        self.assertFalse(_is_lab_host(""))

    def test_extract_from_body(self):
        body = ('<link href="https://fonts.googleapis.com/css2">'
                'fetch("http://fsn.failstation.htb/api/saves/");'
                'const base = "http://failstation.htb";')
        hosts = {h.rstrip(".").lower().split(":")[0] for h in _HOSTPAT.findall(body)}
        lab = {h for h in hosts if _is_lab_host(h)}
        self.assertEqual(lab, {"fsn.failstation.htb", "failstation.htb"})
        self.assertNotIn("fonts.googleapis.com", lab)


if __name__ == "__main__":
    unittest.main()
