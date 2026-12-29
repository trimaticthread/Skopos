"""
Kapsam (scope) koruması: sadece izin verilen hedefleri taramaya izin ver.

Kabul edilen girişler: IP (10.129.247.123), CIDR (10.129.0.0/16), host
adı (target.htb — alt alanları da kapsar), joker (*.example.com).
Kapsam boşsa her şeye izin verilir (geriye dönük uyum). Yetkili pentest/CTF
dışındaki hedeflere yanlışlıkla tarama atmayı önler.
"""

import ipaddress
import re

_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://")


class Scope:
    def __init__(self, entries=None):
        self.nets = []
        self.hosts = set()
        self.suffixes = []
        for e in entries or []:
            self.add(e)

    def add(self, entry):
        e = _SCHEME.sub("", (entry or "").strip().lower())
        if not e:
            return
        if re.match(r"^[0-9.]+/[0-9]{1,2}$", e):
            try:
                self.nets.append(ipaddress.ip_network(e, strict=False))
                return
            except ValueError:
                pass
        e = e.split("/")[0].split(":")[0]  # path/port at
        try:
            ipaddress.ip_address(e)
            self.nets.append(ipaddress.ip_network(e))
            return
        except ValueError:
            pass
        if e.startswith("*."):
            e = e[1:]
        if e.startswith("."):
            self.suffixes.append(e)
        elif e:
            self.hosts.add(e)
            self.suffixes.append("." + e)  # alt alanlar da kapsamda

    def allows(self, target):
        if self.is_empty():
            return True
        t = _SCHEME.sub("", (target or "").strip().lower()).split("/")[0].split(":")[0]
        if not t:
            return False
        try:
            ip = ipaddress.ip_address(t)
            return any(ip in n for n in self.nets)
        except ValueError:
            pass
        if t in self.hosts:
            return True
        return any(t.endswith(s) for s in self.suffixes)

    def is_empty(self):
        return not (self.nets or self.hosts or self.suffixes)


def load(entries=None, path=None):
    items = list(entries or [])
    if path:
        try:
            with open(path, encoding="utf-8") as fh:
                items += [ln.strip() for ln in fh
                          if ln.strip() and not ln.startswith("#")]
        except OSError:
            pass
    return Scope(items)
