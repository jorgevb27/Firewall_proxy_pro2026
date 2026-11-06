"""Parse Squid (fwpro logformat) and Unbound query-log lines into navigation records (spec §16).

Every record states how its data was obtained (spec §65):
* proxy records are OBSERVED: the domain comes from the HTTP request or the TLS SNI;
* DNS records are INFERRED: a query shows intent, not that a connection happened.
Fields that cannot be observed are None, never guessed (e.g. the WAN of a proxied connection).
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from ipaddress import IPv4Address
from urllib.parse import unquote


@dataclass
class NavRecord:
    timestamp: datetime
    source: str  # proxy | dns
    evidence: str  # OBSERVED | INFERRED
    client_ip: str
    domain: str | None = None
    client_mac: str | None = None
    user: str | None = None
    method: str | None = None
    protocol: str | None = None  # http | https | dns
    sni: str | None = None
    server_ip: str | None = None
    server_port: int | None = None
    bytes_sent: int | None = None
    bytes_received: int | None = None
    status: str | None = None
    rule: str | None = None
    action: str | None = None  # allow | deny | blocked | resolved
    application: str | None = None
    confidence: str | None = None
    wan: str | None = None
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        return d


def _opt(v: str) -> str | None:
    return None if v in ("-", "", "[unknown]") else v


def _int(v: str) -> int | None:
    try:
        return int(v)
    except ValueError:
        return None


def _is_ip(v: str | None) -> bool:
    if not v:
        return False
    try:
        IPv4Address(v)
        return True
    except ValueError:
        return False


def parse_squid_line(line: str, intercept_https_port: int | None = None) -> NavRecord | None:
    """Fields (proxy/squid.py LOGFORMAT): ts, client, mac, user, method, domain, sni, server ip,
    server port, bytes from client, bytes to client, squid status, http status, rule, local port."""
    parts = line.split()
    if len(parts) != 15:
        return None
    ts, client, mac, user, method, rdomain, sni, sip, sport, b_in, b_out, sstatus, hstatus, rule, lport = parts
    if method == "-" and sstatus.startswith("NONE"):
        return None  # connection closed before any request (port probes, aborted handshakes)
    if mac == "00:00:00:00:00:00":
        mac = "-"  # Squid's placeholder when the client MAC is unknown
    try:
        timestamp = datetime.fromtimestamp(float(ts), tz=timezone.utc)
    except ValueError:
        return None
    sni_v = _opt(sni)
    domain = _opt(rdomain)
    if sni_v and (domain is None or _is_ip(domain)):
        domain = sni_v  # intercepted TLS: the request "domain" is the IP, the SNI is the name
    is_tls = method == "CONNECT" or (intercept_https_port is not None and _int(lport) == intercept_https_port)
    status = f"{sstatus}/{hstatus}"
    return NavRecord(
        timestamp=timestamp,
        source="proxy",
        evidence="OBSERVED",
        client_ip=client,
        domain=domain.lower() if domain else None,
        client_mac=_opt(mac).lower() if _opt(mac) else None,
        user=unquote(_opt(user)) if _opt(user) else None,
        method=_opt(method),
        protocol="https" if is_tls else "http",
        sni=sni_v,
        server_ip=_opt(sip),
        server_port=_int(sport),
        bytes_sent=_int(b_in),
        bytes_received=_int(b_out),
        status=status,
        rule=_opt(rule),
        action="deny" if "DENIED" in sstatus else None,  # refined with the rule's action by the collector
    )


_UNBOUND = re.compile(r"^\[(\d+)\] unbound\[\d+:\d+\] info: (\S+) (\S+?)\.? (\S+) IN\s*$")


def parse_unbound_line(line: str) -> NavRecord | None:
    m = _UNBOUND.match(line.strip())
    if not m:
        return None
    ts, client, name, qtype = m.groups()
    return NavRecord(
        timestamp=datetime.fromtimestamp(int(ts), tz=timezone.utc),
        source="dns",
        evidence="INFERRED",
        client_ip=client,
        domain=name.lower().rstrip("."),
        protocol="dns",
        extra={"qtype": qtype},
    )
