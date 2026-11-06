"""Serves /metrics rendered by fwpro.monitoring.prometheus with counters growing at a known rate,
for the real Prometheus to scrape (history_sources test). Stdlib only."""

import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, "/src")
from fwpro.monitoring.prometheus import render_prometheus  # noqa: E402

START = time.time()
DEVICE_DOWN_BPS = 1_000_000  # bytes per second
WAN_RX_BPS = 10_000_000


def overview() -> tuple[dict, list[dict]]:
    t = time.time() - START
    wans = [
        {"name": "fibra", "state": "up", "active": True, "latency_ms": 12.0, "loss_pct": 0.0,
         "rx_bytes": int(WAN_RX_BPS * t), "tx_bytes": int(WAN_RX_BPS * t / 10)},
        {"name": "lte", "state": "down", "active": False, "latency_ms": None, "loss_pct": 100.0, "rx_bytes": 0, "tx_bytes": 0},
    ]
    devices = [{"ip": "192.168.10.35", "down_bytes": int(DEVICE_DOWN_BPS * t), "up_bytes": int(DEVICE_DOWN_BPS * t / 4)}]
    return {"live": {"available": True}, "wans": wans}, devices


class H(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        ov, devices = overview()
        body = render_prometheus(ov, time.time(), devices).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


HTTPServer(("0.0.0.0", 9100), H).serve_forever()
