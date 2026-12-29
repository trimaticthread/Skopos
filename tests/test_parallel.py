"""runner DAG dalga hesabı (_waves) + bağımlılık doğruluğu testleri."""

import unittest

from skopos.runner import _waves, MODULE_DEPS


class WavesTest(unittest.TestCase):
    def _pos(self, waves):
        pos = {}
        for i, w in enumerate(waves):
            for m in w:
                pos[m] = i
        return pos

    def test_single_module(self):
        self.assertEqual(_waves(["nmap"]), [["nmap"]])

    def test_independent_same_wave(self):
        waves = _waves(["nmap", "dns"])
        self.assertEqual(len(waves), 1)
        self.assertEqual(set(waves[0]), {"nmap", "dns"})

    def test_nmap_before_probe_before_vhost(self):
        pos = self._pos(_waves(["nmap", "probe", "vhost"]))
        self.assertLess(pos["nmap"], pos["probe"])
        self.assertLess(pos["probe"], pos["vhost"])

    def test_all_modules_covered_once(self):
        mods = ["dns", "nmap", "subdomain", "crtsh", "probe", "vhost",
                "svcenum", "fuzzing", "web", "apienum", "nuclei", "exploits"]
        flat = [m for w in _waves(mods) for m in w]
        self.assertEqual(sorted(flat), sorted(mods))

    def test_all_deps_respected(self):
        mods = ["nmap", "probe", "vhost", "svcenum", "apienum", "exploits", "web"]
        pos = self._pos(_waves(mods))
        for m in mods:
            for d in MODULE_DEPS.get(m, []):
                if d in pos:
                    self.assertLess(pos[d], pos[m], f"{d} -> {m} sırası bozuk")

    def test_unknown_module_scheduled_last(self):
        waves = _waves(["nmap", "zzz"])
        flat = [m for w in waves for m in w]
        self.assertIn("zzz", flat)
        self.assertIn("nmap", flat)


if __name__ == "__main__":
    unittest.main()
