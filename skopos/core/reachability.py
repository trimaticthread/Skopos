"""
Hedef erişilebilirlik ön-kontrolü.

nmap `-Pn` ile her zaman "host up" der; bu yüzden hiç port çıkmadığında
kullanıcı makinenin gerçekten erişilebilir olup olmadığını anlayamaz
(boot halinde mi, VPN bölgesi mi uyuşmuyor, host kapalı mı?). Bu modül
gerçek bir TCP-connect denemesiyle dürüst bir cevap verir ve isteğe bağlı
olarak makine boot olana kadar bekler/tekrar dener.

Yalnızca stdlib (socket) kullanır — ek binary/bağımlılık yoktur.
"""

from __future__ import annotations

import re
import socket
import time
from concurrent.futures import ThreadPoolExecutor

# CTF/HTB'de en sık görülen portlar — hızlı bir canlılık işareti için yeterli.
DEFAULT_PORTS = [21, 22, 25, 53, 80, 110, 135, 139, 143, 443, 445,
                 993, 995, 1433, 1521, 2049, 3000, 3306, 3389, 5432,
                 5985, 6379, 8000, 8080, 8443, 9000, 9200, 27017]


def host_of(target: str) -> str:
    """Hedeften saf host/IP çıkarır (şema, yol ve port atılır)."""
    t = (target or "").strip()
    t = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", t)   # şema at
    t = t.split("/")[0]                                  # yol at
    if t.startswith("[") and "]" in t:                   # IPv6 köşeli parantez
        return t[1:t.index("]")]
    if t.count(":") == 1:                                # host:port -> port at
        t = t.split(":")[0]
    return t


def tcp_open(host: str, port: int, timeout: float = 2.0) -> bool:
    """Tek bir TCP portuna bağlanmayı dener; açıksa True."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (OSError, ValueError, OverflowError):
        return False


def probe(host: str, ports=None, timeout: float = 2.0, workers: int = 24) -> list:
    """Verilen portlara eşzamanlı TCP-connect dener, açık olanları (sıralı) döndürür."""
    ports = list(ports or DEFAULT_PORTS)
    if not ports:
        return []
    open_ports = []
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(ports)))) as pool:
        for port, is_open in pool.map(lambda p: (p, tcp_open(host, p, timeout)), ports):
            if is_open:
                open_ports.append(port)
    return sorted(open_ports)


def wait_reachable(host: str, ports=None, timeout: float = 2.0,
                   wait: float = 0, interval: float = 15):
    """
    Host yaygın portlardan en az birinde cevap verene kadar bekler.
    wait=0 ise tek deneme yapılır. Dönüş: (reachable, open_ports, waited_seconds).
    """
    ports = list(ports or DEFAULT_PORTS)
    start = time.monotonic()
    while True:
        found = probe(host, ports, timeout)
        if found:
            return True, found, time.monotonic() - start
        elapsed = time.monotonic() - start
        if elapsed >= wait:
            return False, [], elapsed
        time.sleep(min(interval, max(1.0, wait - elapsed)))
