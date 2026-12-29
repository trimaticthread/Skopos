"""
OOB (out-of-band) callback altyapısı + egress ön-kontrol.

XXE/SSRF/SQLi-OOB testleri hedefin BİZE geri bağlanmasını gerektirir. Bu
modül:
  * hedefe giden route'tan doğru 'callback IP'yi otomatik bulur (VPN/tun
    adresini elle tahmin etmeye gerek yok),
  * yerel bir HTTP dinleyici (token'lı) ayağa kaldırıp gelen callback'leri
    kaydeder,
  * yerel güvenlik duvarının (ufw) açık olup olmadığını söyler — açıksa
    gelen callback'ler sessizce düşebilir (bu, saatlerce kafa karışıklığına
    yol açan tam o durumdur).

Yalnızca stdlib (socket, http.server, threading). Yetkili lab/CTF kullanımı.
"""

from __future__ import annotations

import http.server
import os
import socket
import threading
import time


def _ip_to(target):
    """Hedefe giden paketlerin çıkacağı yerel kaynak IP (route'a göre).
    UDP soketi gerçek paket göndermez; sadece route'u çözer."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((target, 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def pick_callback_ip(target=None):
    """Callback için kullanılacak yerel IP. Hedef verilirse ona giden
    arayüzün adresi (HTB'de tun0), yoksa varsayılan route'un adresi."""
    return _ip_to(target or "8.8.8.8")


def ufw_active():
    """Yerel ufw güvenlik duvarı etkin mi? (inbound deny varsayılan ise
    hedeften gelen callback'ler düşer)."""
    try:
        with open("/etc/ufw/ufw.conf", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if line.upper().startswith("ENABLED="):
                    return line.split("=", 1)[1].strip().strip('"').lower() == "yes"
    except OSError:
        pass
    return False


class _Handler(http.server.BaseHTTPRequestHandler):
    def _record(self):
        self.server.hits_list.append({
            "path": self.path,
            "client": self.client_address[0],
            "method": self.command,
            "time": time.time(),
        })
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        try:
            self.wfile.write(b"ok\n")
        except OSError:
            pass

    do_GET = _record
    do_POST = _record

    def log_message(self, *args):  # sessiz
        return


class OOBListener:
    """Token'lı yerel HTTP callback dinleyici."""

    def __init__(self, port=0, bind="0.0.0.0"):
        self.bind = bind
        self._srv = http.server.ThreadingHTTPServer((bind, port), _Handler)
        self._srv.hits_list = []
        self.port = self._srv.server_address[1]
        self._thread = None

    def start(self):
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        try:
            self._srv.shutdown()
            self._srv.server_close()
        except Exception:
            pass

    def url(self, token, ip=None):
        return f"http://{ip or self.bind}:{self.port}/{token}"

    def hits(self, token=None):
        if token is None:
            return list(self._srv.hits_list)
        return [h for h in self._srv.hits_list if token in h["path"]]


def preflight(target=None, port=8000):
    """Tarama başında OOB hazırlık bilgisi."""
    return {
        "callback_ip": pick_callback_ip(target),
        "ufw_active": ufw_active(),
        "port": port,
    }
