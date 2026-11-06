"""NOC/SOC overview (spec §47): one payload answering "what is happening in my network now?".

Combines the device inventory (PostgreSQL), live data from the agent (cached by LiveCache) and
recent events. Anything that is not available is reported as such (`available: false` with the
phase that brings it, or None for a missing reading) instead of being filled with placeholders.
"""

from __future__ import annotations

import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv4Network

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from fwpro.agent.client import AgentUnavailable
from fwpro.database.models import ApplicationRow, Device, EventRow, LanRow, VlanRow


@dataclass
class LiveCache:
    """Last data pulled from the agent. Written by the poller thread, read by requests."""

    snapshot: dict | None = None
    devices: list[dict] = field(default_factory=list)
    usage: dict | None = None
    antivirus: dict | None = None
    fetched_at: float = 0.0
    error: str | None = None
    lock: threading.Lock = field(default_factory=threading.Lock)

    def refresh(self, agent) -> None:  # noqa: ANN001 - AgentClient
        try:
            snapshot = agent.metrics_current()
            devices = agent.metrics_devices()
            usage = agent.navigation_usage(60)
        except AgentUnavailable as exc:
            with self.lock:
                self.error = str(exc)
            raise
        try:
            antivirus = agent.antivirus_status()
        except Exception:  # noqa: BLE001 - optional block of the overview
            antivirus = None
        with self.lock:
            self.snapshot, self.devices, self.usage, self.antivirus = snapshot or None, devices, usage, antivirus
            self.fetched_at, self.error = time.time(), None

    def fresh(self, max_age_s: float) -> bool:
        return self.snapshot is not None and time.time() - self.fetched_at <= max_age_s


def _in(ip: str | None, net: IPv4Network) -> bool:
    try:
        return ip is not None and IPv4Address(ip) in net
    except ValueError:
        return False


def device_rows(session: Session, live: list[dict]) -> list[dict]:
    """Inventory joined with live data (by reserved IP, else last observed IP)."""
    by_ip = {d["ip"]: d for d in live}
    rows = []
    known_ips = set()
    for d in session.scalars(select(Device).order_by(Device.id)):
        ip = d.ip or d.last_ip
        known_ips.update(x for x in (d.ip, d.last_ip) if x)
        l = by_ip.get(ip) or {}
        rows.append({
            "id": d.id, "mac": d.mac, "ip": ip, "hostname": d.hostname, "user_name": d.user_name,
            "vlan_id": d.vlan_id, "interface": d.interface, "status": d.status,
            "down_kbps": d.down_kbps, "up_kbps": d.up_kbps,
            "online": bool(l.get("online")), "down_bps": l.get("down_bps", 0), "up_bps": l.get("up_bps", 0),
            "down_bytes": l.get("down_bytes", 0), "up_bytes": l.get("up_bytes", 0),
            "connections": l.get("connections", 0), "last_seen": d.last_seen,
        })
    for ip, l in by_ip.items():
        if ip not in known_ips and l.get("online"):
            rows.append({
                "id": None, "mac": l.get("mac"), "ip": ip, "hostname": "", "user_name": "", "vlan_id": None,
                "interface": None, "status": "unregistered", "online": True,
                "down_bps": l.get("down_bps", 0), "up_bps": l.get("up_bps", 0),
                "down_bytes": l.get("down_bytes", 0), "up_bytes": l.get("up_bytes", 0),
                "connections": l.get("connections", 0), "last_seen": None,
            })
    return rows


def build_overview(session: Session, cache: LiveCache) -> dict:
    with cache.lock:
        snap, live, usage, err, fetched = cache.snapshot, list(cache.devices), cache.usage, cache.error, cache.fetched_at
        av = cache.antivirus
    rows = device_rows(session, live)
    status = Counter(r["status"] for r in rows)
    devices = {
        "total": sum(1 for r in rows if r["status"] != "unregistered"),
        "online": sum(1 for r in rows if r["online"] and r["status"] == "authorized"),
        "offline": sum(1 for r in rows if not r["online"] and r["status"] == "authorized"),
        "blocked": status["blocked"],
        "quarantined": status["quarantined"],
        "unknown": status["unknown"] + status["unregistered"],
    }

    since = datetime.now(timezone.utc) - timedelta(hours=24)
    sev = dict(session.execute(
        select(EventRow.severity, func.count()).where(EventRow.timestamp >= since).group_by(EventRow.severity)
    ).all())
    recent = [
        {"id": e.id, "timestamp": e.timestamp, "type": e.type, "severity": e.severity, "device": e.device,
         "ip": e.ip, "description": e.description, "action": e.action, "status": e.status}
        for e in session.scalars(select(EventRow).order_by(EventRow.timestamp.desc()).limit(10))
    ]

    # Navigation categories: application hits grouped by the application's catalog category.
    categories: Counter[str] = Counter()
    app_cat = {r.spec.get("name"): r.spec.get("category", "other") for r in session.scalars(select(ApplicationRow))}
    apps = (usage or {}).get("applications", [])
    for a in apps:
        name = a["application"]
        categories["sin clasificar" if name == "unknown" else app_cat.get(name, "other")] += a["hits"]
    total_hits = sum(categories.values()) or 1

    # Network map: LANs (with VLAN tag) and their devices.
    vlan_by_iface = {v.spec["name"]: v.spec["vlan_id"] for v in session.scalars(select(VlanRow))}
    network = []
    for lan in session.scalars(select(LanRow).order_by(LanRow.id)):
        net = IPv4Network(lan.spec["network"])
        members = [r for r in rows if _in(r["ip"], net)]
        network.append({
            "name": lan.spec["name"], "interface": lan.spec["interface"], "network": str(net),
            "vlan_id": lan.spec.get("vlan_id") or vlan_by_iface.get(lan.spec["interface"]),
            "devices": len(members), "online": sum(1 for r in members if r["online"]),
        })

    wans = (snap or {}).get("wans", [])
    return {
        "generated_at": datetime.now(timezone.utc),
        "live": {"available": snap is not None, "fetched_at": fetched or None, "error": err},
        "devices": devices,
        "wans": wans,
        "wan_summary": {
            "active": sum(1 for w in wans if w.get("enabled") and w.get("state") in ("up", "unknown")),
            "down": sum(1 for w in wans if w.get("enabled") and w.get("state") == "down"),
            "download_bps": sum(w.get("download_bps") or 0 for w in wans),
        },
        "traffic": {
            "download_bps": (snap or {}).get("lan_down_bps"),
            "upload_bps": (snap or {}).get("lan_up_bps"),
        },
        "security": {
            "critical": sev.get("critical", 0), "high": sev.get("high", 0), "warning": sev.get("warning", 0),
            "source": "events of the last 24 h", "ids_available": True, "ids_phase": 4,
        },
        "antivirus": _antivirus_block(av, session),
        "system": (snap or {}).get("system"),
        "services": (snap or {}).get("services"),
        "connections": (snap or {}).get("connections"),
        "top_applications": [a for a in apps if a["application"] != "unknown"][:6],
        "navigation_categories": [
            {"category": c, "hits": n, "pct": round(100 * n / total_hits, 1)} for c, n in categories.most_common(7)
        ],
        "network": network,
        "recent_events": recent,
    }


def _antivirus_block(av: dict | None, session: Session) -> dict:
    """Real antivirus figures; 'available' is false only when the antivirus is off or unreachable."""
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    detections = session.scalar(select(func.count()).select_from(EventRow).where(
        EventRow.type.in_(("file.malware", "file.suspicious", "file.blocked", "security.ransomware_suspected")),
        EventRow.timestamp >= since)) or 0
    if not av or not av.get("enabled"):
        return {"available": False, "reason": "antivirus desactivado" if av else "sin datos del agente", "detections_24h": detections}
    counters = av.get("gateway", {})
    return {
        "available": bool(av.get("engine", {}).get("available")),
        "engine": av.get("engine"),
        "scanned": counters.get("scanned", 0),
        "blocked": counters.get("blocked", 0),
        "malicious": counters.get("malicious", 0),
        "quarantined": av.get("quarantined", 0),
        "detections_24h": detections,
    }