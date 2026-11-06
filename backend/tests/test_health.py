import socket
import struct
import threading
from ipaddress import IPv4Address

import pytest

from fwpro.agent.runner import CommandResult
from fwpro.multiwan.health import build_dns_query, check_wan, dns_probe, parse_dns_response, parse_ping, tcp_probe
from fwpro.state.models import Wan

PING_OK = """PING 1.1.1.1 (1.1.1.1) from 203.0.113.10 wan1: 56(84) bytes of data.

--- 1.1.1.1 ping statistics ---
5 packets transmitted, 4 received, 20% packet loss, time 812ms
rtt min/avg/max/mdev = 11.204/12.513/14.880/1.302 ms
"""

PING_DEAD = """--- 1.1.1.1 ping statistics ---
5 packets transmitted, 0 received, 100% packet loss, time 4089ms
"""


def test_parse_ping():
    s = parse_ping(PING_OK)
    assert (s.sent, s.received) == (5, 4)
    assert s.loss_pct == 20.0
    assert s.rtt_avg_ms == 12.513 and s.rtt_mdev_ms == 1.302


def test_parse_ping_total_loss_and_garbage():
    assert parse_ping(PING_DEAD).loss_pct == 100.0
    assert parse_ping("ping: unknown iface").sent == 0


def _dns_response(query: bytes, addrs: list[str], rcode: int = 0) -> bytes:
    qid = struct.unpack("!H", query[:2])[0]
    question = query[12:]
    header = struct.pack("!HHHHHH", qid, 0x8180 | rcode, 1, len(addrs), 0, 0)
    answers = b"".join(struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4) + socket.inet_aton(a) for a in addrs)
    return header + question + answers


def test_dns_codec_roundtrip():
    q = build_dns_query("www.google.com", 0x1234)
    resp = _dns_response(q, ["142.250.1.1", "142.250.1.2"])
    assert parse_dns_response(resp, 0x1234) == [IPv4Address("142.250.1.1"), IPv4Address("142.250.1.2")]


def test_dns_rejects_wrong_id_and_errors():
    q = build_dns_query("example.com", 7)
    with pytest.raises(ValueError, match="id mismatch"):
        parse_dns_response(_dns_response(q, ["1.2.3.4"]), 8)
    with pytest.raises(ValueError, match="rcode 3"):
        parse_dns_response(_dns_response(q, [], rcode=3), 7)


@pytest.fixture
def udp_dns_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))

    def serve():
        data, addr = sock.recvfrom(512)
        sock.sendto(_dns_response(data, ["93.184.216.34"]), addr)

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield sock.getsockname()[1]
    sock.close()


def test_dns_probe_against_local_server(udp_dns_server):
    assert dns_probe(None, IPv4Address("127.0.0.1"), "example.com", 2.0, port=udp_dns_server) == [IPv4Address("93.184.216.34")]


def test_tcp_probe_local():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    try:
        assert tcp_probe(None, IPv4Address("127.0.0.1"), srv.getsockname()[1], 2.0) >= 0
    finally:
        srv.close()


class PingRunner:
    def __init__(self, output: str):
        self.output = output
        self.calls = []

    def run(self, args, *, input=None, timeout=30.0):
        self.calls.append(args)
        return CommandResult(tuple(args), 0, self.output, "")


def test_gateway_ping_alone_is_not_enough():
    """ICMP passes but DNS fails -> WAN is not healthy (spec §10)."""
    wan = Wan(id=1, name="w", interface="wan1", gateway="203.0.113.1",
              health={"dns_server": "127.0.0.1", "https_host": None, "timeout_s": 0.3})
    runner = PingRunner(PING_OK)
    result = check_wan(wan, runner, bind=False)  # nothing listens on 127.0.0.1:53 in tests
    assert result.checks["icmp"] is True
    assert result.checks["dns"] is False
    assert result.ok is False
    assert ["-I", "wan1"] not in [c[-3:-1] for c in runner.calls]


def test_thresholds_fail_wan():
    wan = Wan(id=1, name="w", interface="wan1", gateway="203.0.113.1",
              health={"dns_server": None, "https_host": None, "max_loss_pct": 10})
    result = check_wan(wan, PingRunner(PING_OK), bind=False)
    assert result.checks == {"icmp": True}
    assert result.ok is False and "thresholds" in result.errors


def test_probe_binds_to_wan_interface():
    wan = Wan(id=1, name="w", interface="wan1", gateway="203.0.113.1", health={"dns_server": None, "https_host": None})
    runner = PingRunner(PING_OK)
    assert check_wan(wan, runner, bind=True).ok is True
    assert all("-I" in c and c[c.index("-I") + 1] == "wan1" for c in runner.calls)
