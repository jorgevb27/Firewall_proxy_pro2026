import http.server
import json
import threading
import time
from ipaddress import IPv4Address

import pytest

from fwpro.agent import nettools
from fwpro.agent.runner import CommandResult

UP = {"flags": ["UP", "LOWER_UP"], "addr_info": [{"family": "inet", "local": "10.0.0.2", "prefixlen": 24}]}
PING_OK = ("PING 8.8.8.8 (8.8.8.8) 56(84) bytes of data.\n64 bytes from 8.8.8.8: icmp_seq=1 ttl=117 time=14.0 ms\n\n"
           "5 packets transmitted, 5 received, 0% packet loss, time 2006ms\nrtt min/avg/max/mdev = 13.9/14.2/14.4/0.2 ms\n")


class Runner:
    def __init__(self, card=UP, ping=(0, PING_OK, "")):
        self.card, self.answer, self.commands = card, ping, []

    def run(self, args, *, input=None, timeout=30.0):
        self.commands.append(args)
        if args[0] == "ping":
            return CommandResult(tuple(args), *self.answer)
        if args[2] == "route":
            return CommandResult(tuple(args), 0, json.dumps([{"dev": "wan1"}]), "")
        if self.card is None:
            return CommandResult(tuple(args), 1, "", "does not exist")
        return CommandResult(tuple(args), 0, json.dumps([{"ifname": args[-1], **self.card}]), "")


@pytest.mark.parametrize("card, text", [
    (None, "no existe"),
    ({"flags": [], "addr_info": []}, "apagada"),
    ({"flags": ["UP"], "addr_info": []}, "no detecta cable"),
    ({"flags": ["UP", "LOWER_UP"], "addr_info": [{"family": "inet6"}]}, "no tiene IP"),
])
def test_card_problems_are_explained_without_sending_traffic(card, text):
    r = Runner(card)
    assert text in nettools.connection_test(r, "wan1")["summary"]
    assert text in nettools.ping(r, "8.8.8.8", "wan1", 3)["error"]
    assert text in nettools.speed_test(r, "wan1")["error"]
    assert not [c for c in r.commands if c[0] == "ping"]


@pytest.mark.parametrize("ping_ok, dns_ok, web_ok, ok, text", [
    (True, True, True, True, "Hay Internet por wan1."),
    (False, True, True, True, "ping está bloqueado"),
    (True, False, False, False, "falla el DNS"),
    (True, True, False, False, "falla la web"),
    (False, False, False, False, "Sin Internet"),
])
def test_connection_summary(monkeypatch, ping_ok, dns_ok, web_ok, ok, text):
    def probe(good, value):
        def fn(*_a, **_k):
            if not good:
                raise TimeoutError
            return value
        return fn
    monkeypatch.setattr(nettools, "dns_probe", probe(dns_ok, [IPv4Address("192.0.2.1")]))
    monkeypatch.setattr(nettools, "https_probe", probe(web_ok, 200))
    r = Runner(ping=(0, PING_OK, "") if ping_ok else (1, "4 packets transmitted, 0 received, 100% packet loss\n", ""))
    out = nettools.connection_test(r, None)
    assert out["ok"] is ok and text in out["summary"] and len(out["steps"]) == 4


def test_ping_result_and_errors():
    r = Runner()
    out = nettools.ping(r, "8.8.8.8", "wan1", 5)
    assert out["ok"] and out["latency_ms"] == 14.2 and r.commands[-1][-3:] == ["-I", "wan1", "8.8.8.8"]
    assert "No se encontró" in nettools.ping(Runner(ping=(2, "", "ping: x.test: Name or service not known")), "x.test", None, 1)["error"]
    assert "no responde" in nettools.ping(Runner(ping=(1, "3 packets transmitted, 0 received, 100% packet loss\n", "")), "10.0.0.9", None, 3)["error"]


@pytest.mark.parametrize("host", ["-f", "a b", "8.8.8.8;id", "$(id)", "", "x-", "8.8.8.8\n"])
def test_ping_rejects_anything_that_is_not_a_host(host):
    r = Runner()
    with pytest.raises(ValueError):
        nettools.ping(r, host, None, 1)
    assert r.commands == []


class _Limited(http.server.BaseHTTPRequestHandler):
    """Serves and accepts data at a known rate per connection."""

    rate = 2_000_000  # bytes/s
    status = 200

    def do_GET(self):
        self.send_response(self.status)
        self.end_headers()
        try:
            while self.status == 200:
                self.wfile.write(bytes(self.rate // 50))
                time.sleep(1 / 50)
        except OSError:
            pass

    def do_POST(self):
        try:
            left = int(self.headers["Content-Length"])
            while left > 0 and (data := self.rfile.read(self.rate // 50)):
                left -= len(data)
                time.sleep(1 / 50)
        except OSError:
            pass

    def log_message(self, *_a):
        pass


@pytest.fixture
def server():
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Limited)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield nettools.SpeedTarget("localhost", IPv4Address("127.0.0.1"), s.server_address[1], tls=False)
    s.shutdown()


def test_speed_matches_a_known_rate(server):
    out = nettools.speed_test(Runner(), None, seconds=4, streams=2, target=server)
    assert out["ok"], out["error"]
    assert 22 < out["download_mbps"] < 36  # 2 connections x 16 Mbps, minus sleep overhead
    assert 18 < out["upload_mbps"] < 45


def test_speed_service_refusal_is_reported(server, monkeypatch):
    monkeypatch.setattr(_Limited, "status", 429)
    assert "esperar unos minutos" in nettools.speed_test(Runner(), None, seconds=2, streams=1, target=server)["error"]


def test_only_one_speed_test_at_a_time():
    with nettools._speed_lock, pytest.raises(nettools.Busy):
        nettools.speed_test(Runner(), None)


def test_api_permissions_validation_and_audit(client, login):
    h = login()
    for tool, body in (("connection", {}), ("speed", {"interface": "wan1"}), ("ping", {"host": "google.com"})):
        r = client.post(f"/api/system/nettools/{tool}", json=body, headers=h)
        assert r.status_code == 200 and r.json()["ok"], r.text
    assert client.post("/api/system/nettools/ping", json={"host": "-f"}, headers=h).status_code == 422
    assert client.post("/api/system/nettools/connection", json={"interface": "a;b"}, headers=h).status_code == 422
    assert "nettools.ping" in client.get("/api/audit", headers=h).text
    viewer = login("viewer", "read_only")
    assert client.post("/api/system/nettools/speed", json={}, headers=viewer).status_code == 403
