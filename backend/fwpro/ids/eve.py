"""Parse Suricata EVE JSON alert/drop records into fwpro security alerts."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import IPv4Address, IPv4Network

# Categories that justify "critical" when Suricata also gives them its top priority (1).
CRITICAL_CATEGORIES = ("trojan", "malware", "command and control", "exploit", "ransomware", "backdoor")


@dataclass(frozen=True)
class IdsAlert:
    timestamp: datetime
    sid: int
    signature: str
    category: str
    priority: int  # Suricata severity: 1 highest .. 3/4 lowest
    severity: str  # fwpro: critical | high | warning | info
    action: str  # allowed | blocked (blocked only happens in IPS mode)
    proto: str
    src_ip: str
    src_port: int | None
    dest_ip: str
    dest_port: int | None
    app_proto: str | None
    internal_ip: str | None  # the HOME_NET side: the device to isolate
    remote_ip: str | None  # the other side: the address to block


def severity_for(priority: int, category: str) -> str:
    if priority <= 1:
        return "critical" if any(c in category.lower() for c in CRITICAL_CATEGORIES) else "high"
    if priority == 2:
        return "warning"
    return "info"


def _in(ip: str, nets: list[IPv4Network]) -> bool:
    try:
        a = IPv4Address(ip)
    except ValueError:
        return False
    return any(a in n for n in nets)


def parse_eve_line(line: str, home_net: list[IPv4Network]) -> IdsAlert | None:
    try:
        rec = json.loads(line)
    except ValueError:
        return None
    if rec.get("event_type") not in ("alert", "drop") or "alert" not in rec:
        return None
    a = rec["alert"]
    try:
        ts = datetime.fromisoformat(rec["timestamp"].replace("Z", "+00:00"))
    except (KeyError, ValueError):
        ts = datetime.now(timezone.utc)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    src, dst = rec.get("src_ip", ""), rec.get("dest_ip", "")
    src_in, dst_in = _in(src, home_net), _in(dst, home_net)
    internal = src if src_in else dst if dst_in else None
    remote = dst if src_in and not dst_in else src if dst_in and not src_in else None
    priority = int(a.get("severity", 3))
    category = a.get("category", "") or ""
    return IdsAlert(
        timestamp=ts,
        sid=int(a.get("signature_id", 0)),
        signature=a.get("signature", "")[:300],
        category=category,
        priority=priority,
        severity=severity_for(priority, category),
        action="blocked" if a.get("action") == "blocked" or rec["event_type"] == "drop" else "allowed",
        proto=rec.get("proto", ""),
        src_ip=src,
        src_port=rec.get("src_port"),
        dest_ip=dst,
        dest_port=rec.get("dest_port"),
        app_proto=rec.get("app_proto"),
        internal_ip=internal,
        remote_ip=remote,
    )
