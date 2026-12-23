"""On-demand Internet tests for the dashboard: connection check, ping and speed test.

They run on the gateway, optionally through one card, and never change its configuration. Texts are
shown to the administrator as they are, so they are in Spanish like the rest of the dashboard.
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import statistics
import struct
import threading
import time
from dataclasses import dataclass
from ipaddress import IPv4Address

from fwpro.agent.runner import CommandRunner
from fwpro.multiwan.health import _socket, dns_probe, https_probe, icmp_probe, parse_ping, tcp_probe

DNS_SERVERS = (IPv4Address("1.1.1.1"), IPv4Address("8.8.8.8"))
WEB_HOST = "www.google.com"
SPEED_HOST = "speed.cloudflare.com"
# No leading dash: the value can never be read by ping as an option.
HOST_PATTERN = r"^[A-Za-z0-9]([A-Za-z0-9.\-]{0,251}[A-Za-z0-9])?$"
IFACE_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,14}$"

CHUNK = 64 * 1024
REQUEST_BYTES = 25_000_000
MAX_BYTES = 400_000_000  # per direction: bounds what a test costs on a fast or metered line
WARMUP_S = 1.0  # handshakes and TCP slow start are not the speed of the line


class Busy(ValueError):
    pass


# ---------------------------------------------------------------------------- card


def _json(runner: CommandRunner, args: list[str]) -> list[dict]:
    res = runner.run(args)
    return json.loads(res.stdout or "[]") if res.ok else []


def card_problem(runner: CommandRunner, iface: str) -> str | None:
    """Why this card cannot reach anything yet, or None."""
    info = next((i for i in _json(runner, ["ip", "-j", "addr", "show", "dev", iface]) if i.get("ifname") == iface), None)
    if info is None:
        return f"La tarjeta {iface} no existe."
    flags = info.get("flags", [])
    if "UP" not in flags:
        return f"La tarjeta {iface} está apagada: configúrala y aplica los cambios."
    if "LOWER_UP" not in flags:
        return f"La tarjeta {iface} no detecta cable."
    if not any(a.get("family") == "inet" for a in info.get("addr_info", [])):
        return f"La tarjeta {iface} no tiene IP: configúrala y aplica los cambios."
    return None


def _way_out(runner: CommandRunner) -> str | None:
    routes = _json(runner, ["ip", "-j", "route", "get", str(DNS_SERVERS[0])])
    return routes[0].get("dev") if routes else None


# ---------------------------------------------------------------------------- connection


def _why(exc: Exception) -> str:
    if isinstance(exc, TimeoutError):
        return "sin respuesta"
    if isinstance(exc, ssl.SSLError):
        return "la conexión segura falló (¿fecha del servidor o portal del proveedor?)"
    return getattr(exc, "strerror", None) or str(exc)


def connection_test(runner: CommandRunner, iface: str | None) -> dict:
    via = iface or _way_out(runner)
    steps: list[dict] = []

    def done(ok: bool, summary: str) -> dict:
        return {"ok": ok, "interface": via, "summary": summary, "steps": steps}

    if via is None:
        return done(False, "Sin Internet: el servidor no tiene ruta de salida.")
    problem = card_problem(runner, via)
    steps.append({"name": "Tarjeta", "ok": problem is None, "detail": problem or f"{via} con cable e IP"})
    if problem:
        return done(False, problem)

    pings = [icmp_probe(runner, iface, t, 4, 2) for t in DNS_SERVERS]
    received = sum(p.received for p in pings)
    rtts = [p.rtt_avg_ms for p in pings if p.rtt_avg_ms is not None]
    ping_ok = received > 0
    steps.append({"name": "Ping", "ok": ping_ok,
                  "detail": f"{statistics.mean(rtts):.0f} ms, {received} de {sum(p.sent for p in pings)} respuestas" if rtts else "sin respuesta"})

    address, reason = None, ""
    for server in DNS_SERVERS:
        try:
            address = dns_probe(iface, server, WEB_HOST, 3)[0]
            break
        except (OSError, ValueError) as exc:
            reason = _why(exc)
    steps.append({"name": "DNS", "ok": address is not None, "detail": f"{WEB_HOST} → {address}" if address else reason})

    web_ok, detail = False, "no se pudo probar sin DNS"
    if address:
        try:
            https_probe(iface, address, WEB_HOST, 5)
            web_ok, detail = True, f"{WEB_HOST} responde"
        except (OSError, ValueError) as exc:
            detail = _why(exc)
    steps.append({"name": "Web", "ok": web_ok, "detail": detail})

    if web_ok:
        return done(True, f"Hay Internet por {via}." + ("" if ping_ok else " El ping está bloqueado, pero la web funciona."))
    if ping_ok:
        return done(False, f"Hay conexión por {via}, pero falla " + ("la web." if address else "el DNS."))
    return done(False, f"Sin Internet por {via}: revisa el router y la puerta de enlace.")


# ---------------------------------------------------------------------------- ping


def ping(runner: CommandRunner, host: str, iface: str | None, count: int) -> dict:
    if not re.fullmatch(HOST_PATTERN, host):
        raise ValueError("invalid host")
    if iface and (problem := card_problem(runner, iface)):
        return {"ok": False, "error": problem, "output": ""}
    args = ["ping", "-4", "-c", str(count), "-i", "0.5", "-W", "2", *(["-I", iface] if iface else []), host]
    res = runner.run(args, timeout=count * 0.5 + 12)
    stats = parse_ping(res.stdout)
    error = None
    if stats.sent == 0:
        unknown = any(t in res.stderr for t in ("not known", "name resolution", "No address"))
        error = f"No se encontró «{host}»: revisa el nombre o el DNS." if unknown else (res.stderr.strip() or "El ping no pudo ejecutarse.")
    elif stats.received == 0:
        error = f"{host} no responde. Algunos equipos y routers bloquean el ping aunque funcionen."
    return {"ok": stats.received > 0, "error": error, "sent": stats.sent, "received": stats.received,
            "loss_pct": stats.loss_pct, "latency_ms": stats.rtt_avg_ms, "output": res.stdout[-4000:]}


# ---------------------------------------------------------------------------- speed


@dataclass(frozen=True)
class SpeedTarget:
    host: str
    address: IPv4Address
    port: int = 443
    tls: bool = True


def _acked(sock: socket.socket) -> int:
    """Bytes the other end confirmed (tcpi_bytes_acked). Counting send() would count what is still
    waiting in local buffers, which on a slow uplink is most of it."""
    info = sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 128)
    return struct.unpack_from("Q", info, 120)[0]


class _Transfer:
    """Several parallel connections moving data in one direction until told to stop."""

    def __init__(self, target: SpeedTarget, iface: str | None, upload: bool, streams: int) -> None:
        self.target, self.iface, self.upload = target, iface, upload
        self.totals = [0] * streams
        self.stop = threading.Event()
        self.errors: list[Exception] = []

    def _request(self, slot: int) -> None:
        base = self.totals[slot]
        with _socket(socket.SOCK_STREAM, self.iface, 5) as raw:
            raw.connect((str(self.target.address), self.target.port))
            sock = ssl.create_default_context().wrap_socket(raw, server_hostname=self.target.host) if self.target.tls else raw
            with sock:
                head = f"Host: {self.target.host}\r\nUser-Agent: fwpro-speedtest\r\nConnection: close\r\n"
                if self.upload:
                    sock.sendall(f"POST /__up HTTP/1.1\r\n{head}Content-Length: {REQUEST_BYTES}\r\n\r\n".encode())
                    left = REQUEST_BYTES
                    while left > 0 and not self.stop.is_set():
                        block = bytes(min(CHUNK, left))
                        sock.sendall(block)
                        left -= len(block)
                        self.totals[slot] = base + _acked(sock)
                    if left == 0:
                        self._status(sock.recv(CHUNK))
                        self.totals[slot] = base + _acked(sock)
                    return
                sock.sendall(f"GET /__down?bytes={REQUEST_BYTES} HTTP/1.1\r\n{head}\r\n".encode())
                self._status(sock.recv(CHUNK))
                while not self.stop.is_set() and (data := sock.recv(CHUNK)):
                    self.totals[slot] += len(data)

    @staticmethod
    def _status(answer: bytes) -> None:
        parts = answer.split(b"\r\n", 1)[0].split()
        if len(parts) < 2 or parts[1] != b"200":
            code = parts[1].decode("latin-1") if len(parts) > 1 else "?"
            raise ValueError("el servicio de medición pide esperar unos minutos" if code == "429" else f"el servicio de medición respondió {code}")

    def _work(self, slot: int) -> None:
        try:
            while not self.stop.is_set():
                self._request(slot)
        except (OSError, ValueError) as exc:
            if not self.stop.is_set():
                self.errors.append(exc)

    def run(self, seconds: float) -> float:
        """Megabits per second, measured after the warm-up."""
        threads = [threading.Thread(target=self._work, args=(i,), daemon=True) for i in range(len(self.totals))]
        start = time.monotonic()
        for t in threads:
            t.start()
        mark_time, mark_bytes = start, 0
        while True:
            time.sleep(0.05)
            now, total = time.monotonic(), sum(self.totals)
            if mark_time == start and now - start >= WARMUP_S:
                mark_time, mark_bytes = now, total
            if now - start >= seconds or total >= MAX_BYTES or not any(t.is_alive() for t in threads):
                break
        self.stop.set()
        for t in threads:
            t.join(timeout=6)
        moved, elapsed = total - mark_bytes, now - mark_time
        if moved <= 0 or elapsed <= 0:
            raise self.errors[0] if self.errors else TimeoutError()
        return moved * 8 / elapsed / 1e6


_speed_lock = threading.Lock()


def speed_test(runner: CommandRunner, iface: str | None, *, seconds: float = 6.0, streams: int = 4,
               target: SpeedTarget | None = None) -> dict:
    if not _speed_lock.acquire(blocking=False):
        raise Busy("Ya hay un test de velocidad en marcha: espera a que termine.")
    try:
        via = iface or _way_out(runner)
        out: dict = {"ok": False, "interface": via, "error": None, "download_mbps": None, "upload_mbps": None, "latency_ms": None}
        problem = card_problem(runner, via) if via else "Sin Internet: el servidor no tiene ruta de salida."
        if problem:
            return out | {"error": problem}
        try:
            target = target or SpeedTarget(SPEED_HOST, dns_probe(iface, DNS_SERVERS[0], SPEED_HOST, 3)[0])
            out["latency_ms"] = statistics.median(tcp_probe(iface, target.address, target.port, 3) for _ in range(5))
            out["download_mbps"] = _Transfer(target, iface, False, streams).run(seconds)
            out["upload_mbps"] = _Transfer(target, iface, True, streams).run(seconds)
            out["ok"] = True
        except (OSError, ValueError) as exc:
            out["error"] = f"No se pudo completar el test: {_why(exc)}."
        return out
    finally:
        _speed_lock.release()
