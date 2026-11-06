"""Real WAN health probes: ICMP, DNS, HTTPS and TCP, each forced through one WAN device.

Every probe socket is bound with SO_BINDTODEVICE; the routing plan adds `oif <dev> lookup
<table>` rules so bound sockets use that WAN's table. This requires Linux and CAP_NET_RAW /
CAP_NET_ADMIN (the agent runs as root). `iface=None` skips binding (tests, development).
"""

from __future__ import annotations

import re
import secrets
import socket
import ssl
import struct
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from ipaddress import IPv4Address

from fwpro.agent.runner import CommandRunner
from fwpro.state.models import HealthCheck, Wan

SO_BINDTODEVICE = getattr(socket, "SO_BINDTODEVICE", 25)


# ---------------------------------------------------------------------------- ICMP


@dataclass(frozen=True)
class PingStats:
    sent: int
    received: int
    rtt_avg_ms: float | None
    rtt_mdev_ms: float | None  # iputils' mean deviation, used as jitter

    @property
    def loss_pct(self) -> float:
        return 100.0 if self.sent == 0 else 100.0 * (self.sent - self.received) / self.sent


_PING_COUNTS = re.compile(r"(\d+) packets transmitted, (\d+) (?:packets )?received")
_PING_RTT = re.compile(r"= [\d.]+/([\d.]+)/[\d.]+/([\d.]+) ms")


def parse_ping(output: str) -> PingStats:
    counts = _PING_COUNTS.search(output)
    if not counts:
        return PingStats(0, 0, None, None)
    rtt = _PING_RTT.search(output)
    return PingStats(
        int(counts.group(1)),
        int(counts.group(2)),
        float(rtt.group(1)) if rtt else None,
        float(rtt.group(2)) if rtt else None,
    )


def icmp_probe(runner: CommandRunner, iface: str | None, target: IPv4Address, count: int, timeout: float) -> PingStats:
    args = ["ping", "-n", "-q", "-c", str(count), "-i", "0.2", "-W", str(max(1, round(timeout)))]
    if iface:
        args += ["-I", iface]
    res = runner.run([*args, str(target)], timeout=count * 0.2 + timeout + 5)
    return parse_ping(res.stdout)


# ---------------------------------------------------------------------------- DNS


def build_dns_query(name: str, qid: int) -> bytes:
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # RD=1, one question
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.rstrip(".").split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN


def _skip_name(data: bytes, offset: int) -> int:
    while True:
        length = data[offset]
        if length & 0xC0 == 0xC0:  # compression pointer
            return offset + 2
        if length == 0:
            return offset + 1
        offset += 1 + length


def parse_dns_response(data: bytes, qid: int) -> list[IPv4Address]:
    """Return the A records of a response; raise ValueError on mismatch or error rcode."""
    if len(data) < 12:
        raise ValueError("short DNS response")
    rid, flags, qd, an, _, _ = struct.unpack("!HHHHHH", data[:12])
    if rid != qid:
        raise ValueError("DNS id mismatch")
    if not flags & 0x8000:
        raise ValueError("not a DNS response")
    if rcode := flags & 0x000F:
        raise ValueError(f"DNS rcode {rcode}")
    offset = 12
    for _ in range(qd):
        offset = _skip_name(data, offset) + 4
    addresses = []
    for _ in range(an):
        offset = _skip_name(data, offset)
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset : offset + 10])
        offset += 10
        if rtype == 1 and rdlen == 4:
            addresses.append(IPv4Address(data[offset : offset + 4]))
        offset += rdlen
    return addresses


def _socket(kind: int, iface: str | None, timeout: float) -> socket.socket:
    sock = socket.socket(socket.AF_INET, kind)
    sock.settimeout(timeout)
    if iface:
        sock.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, iface.encode())
    return sock


def dns_probe(iface: str | None, server: IPv4Address, name: str, timeout: float, port: int = 53) -> list[IPv4Address]:
    qid = secrets.randbelow(0xFFFF)
    with _socket(socket.SOCK_DGRAM, iface, timeout) as sock:
        sock.sendto(build_dns_query(name, qid), (str(server), port))
        deadline = time.monotonic() + timeout
        while True:
            sock.settimeout(max(0.01, deadline - time.monotonic()))
            data, addr = sock.recvfrom(4096)
            if addr[0] == str(server):  # ignore stray packets from other sources
                break
    answers = parse_dns_response(data, qid)
    if not answers:
        raise ValueError(f"no A record for {name}")
    return answers


# ---------------------------------------------------------------------------- TCP / HTTPS


def tcp_probe(iface: str | None, host: IPv4Address, port: int, timeout: float) -> float:
    start = time.monotonic()
    with _socket(socket.SOCK_STREAM, iface, timeout) as sock:
        sock.connect((str(host), port))
    return (time.monotonic() - start) * 1000


def https_probe(iface: str | None, address: IPv4Address, hostname: str, timeout: float, port: int = 443) -> int:
    """TLS handshake with certificate verification + HEAD request; returns the HTTP status."""
    ctx = ssl.create_default_context()
    with _socket(socket.SOCK_STREAM, iface, timeout) as raw:
        raw.connect((str(address), port))
        with ctx.wrap_socket(raw, server_hostname=hostname) as tls:
            tls.sendall(f"HEAD / HTTP/1.1\r\nHost: {hostname}\r\nUser-Agent: fwpro-health\r\nConnection: close\r\n\r\n".encode())
            status_line = tls.recv(256).split(b"\r\n", 1)[0].decode("latin-1")
    parts = status_line.split()
    if len(parts) < 2 or not parts[0].startswith("HTTP/"):
        raise ValueError(f"unexpected HTTP response: {status_line!r}")
    return int(parts[1])


# ---------------------------------------------------------------------------- combined check


@dataclass
class ProbeResult:
    wan_id: int
    ok: bool
    latency_ms: float | None = None
    loss_pct: float = 100.0
    jitter_ms: float | None = None
    checks: dict[str, bool] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def _attempt(result: ProbeResult, name: str, fn: Callable[[], object]) -> object | None:
    try:
        value = fn()
    except (OSError, ValueError, ssl.SSLError) as exc:
        result.checks[name] = False
        result.errors[name] = f"{type(exc).__name__}: {exc}"
        return None
    result.checks[name] = True
    return value


def check_wan(wan: Wan, runner: CommandRunner, *, bind: bool = True) -> ProbeResult:
    """Run every configured probe for `wan`. Healthy only if all of them pass (spec §10)."""
    hc: HealthCheck = wan.health
    iface = wan.interface if bind else None
    result = ProbeResult(wan_id=wan.id, ok=False)

    stats = [icmp_probe(runner, iface, t, hc.ping_count, hc.timeout_s) for t in hc.icmp_targets]
    sent = sum(s.sent for s in stats)
    received = sum(s.received for s in stats)
    result.loss_pct = 100.0 if sent == 0 else 100.0 * (sent - received) / sent
    rtts = [s.rtt_avg_ms for s in stats if s.rtt_avg_ms is not None]
    mdevs = [s.rtt_mdev_ms for s in stats if s.rtt_mdev_ms is not None]
    result.latency_ms = sum(rtts) / len(rtts) if rtts else None
    result.jitter_ms = sum(mdevs) / len(mdevs) if mdevs else None
    result.checks["icmp"] = received > 0
    if not received:
        result.errors["icmp"] = "no ICMP replies"

    resolved: list[IPv4Address] | None = None
    if hc.dns_server is not None:
        resolved = _attempt(result, "dns", lambda: dns_probe(iface, hc.dns_server, hc.dns_query, hc.timeout_s))  # type: ignore[assignment]

    if hc.https_host:
        def https() -> int:
            addrs = resolved if resolved and hc.https_host == hc.dns_query else None
            if addrs is None:
                if hc.dns_server is None:
                    raise ValueError("https check needs dns_server to resolve the host through this WAN")
                addrs = dns_probe(iface, hc.dns_server, hc.https_host, hc.timeout_s)
            return https_probe(iface, addrs[0], hc.https_host, hc.timeout_s)

        _attempt(result, "https", https)

    for target in hc.tcp_targets:
        _attempt(result, f"tcp:{target.host}:{target.port}", lambda t=target: tcp_probe(iface, t.host, t.port, hc.timeout_s))

    within_thresholds = result.loss_pct <= hc.max_loss_pct and (
        result.latency_ms is None or result.latency_ms <= hc.max_latency_ms
    )
    if not within_thresholds:
        result.errors["thresholds"] = f"loss {result.loss_pct:.0f}% latency {result.latency_ms} ms"
    result.ok = all(result.checks.values()) and within_thresholds
    return result
