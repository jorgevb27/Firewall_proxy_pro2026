"""Report computation (spec §58). Output is plain tables, so the dashboard, CSV, JSON and PDF all
render the same figures:

    {"sections": [{"id", "title", "available", "reason", "columns": [{key, label, type}],
                   "rows": [...], "note", "chart": {"label", "value"} | None}], ...}

Sources: events and inventory (PostgreSQL, always), traffic and WAN availability (Prometheus),
navigation (Loki). Device attribution uses the current inventory (IP -> device); an IP that
changed owner during the period is attributed to its current owner.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from fwpro.applications.catalog import BUILTIN
from fwpro.core.events import Event, Severity
from fwpro.database.models import ApplicationRow, Device, EventRow, LanRow, NotificationRow, WanRow
from fwpro.notifications.classify import classify
from fwpro.notifications.format import CATEGORY_LABEL
from fwpro.notifications.models import Category
from fwpro.reports.models import ReportSpec, Section
from fwpro.reports.sources import Loki, Prometheus, SourceUnavailable

MAX_EVENTS = 500_000
TOP = 25

THREAT_TYPES = ("ids.alert", "ids.alert_summary", "ioc.hit", "security.port_scan", "security.lateral_movement",
                "device.spoofing_suspected")
MALWARE_TYPES = ("file.malware", "sandbox.malicious", "security.ransomware_suspected", "file.suspicious", "file.blocked")

TITLES = {
    Section.SUMMARY: "Resumen", Section.THREATS: "Amenazas", Section.MALWARE: "Malware y ransomware",
    Section.DEVICES: "Por equipo", Section.USERS: "Por usuario", Section.VLANS: "Por VLAN", Section.WANS: "Por WAN",
    Section.APPLICATIONS: "Aplicaciones", Section.DOMAINS: "Dominios", Section.CATEGORIES: "Categorías de navegación",
}


@dataclass
class Sources:
    prometheus: Prometheus | None = None
    loki: Loki | None = None


def _col(key: str, label: str, type_: str = "text") -> dict:
    return {"key": key, "label": label, "type": type_}


def _section(sid: Section, columns: list[dict], rows: list[dict], *, note: str | None = None,
             chart: tuple[str, str] | None = None) -> dict:
    return {"id": sid.value, "title": TITLES[sid], "available": True, "reason": None, "columns": columns, "rows": rows,
            "note": note, "chart": {"label": chart[0], "value": chart[1]} if chart else None}


def _unavailable(sid: Section, reason: str) -> dict:
    return {"id": sid.value, "title": TITLES[sid], "available": False, "reason": reason, "columns": [], "rows": [],
            "note": None, "chart": None}


@dataclass
class _Ev:
    timestamp: datetime
    type: str
    severity: str
    ip: str | None
    mac: str | None
    description: str
    metadata: dict


class _Inventory:
    def __init__(self, session: Session) -> None:
        self.devices = list(session.scalars(select(Device)))
        self.by_ip: dict[str, Device] = {}
        for d in self.devices:
            for ip in (d.ip, d.last_ip):
                if ip:
                    self.by_ip.setdefault(ip, d)
        self.lans = [(r.spec.get("name"), r.spec.get("network"), r.spec.get("vlan_id")) for r in session.scalars(select(LanRow))]
        self.wans = {r.id: r.spec.get("name", str(r.id)) for r in session.scalars(select(WanRow))}

    def vlan_of(self, ip: str | None, device: Device | None) -> int | None:
        if device is not None and device.vlan_id:
            return device.vlan_id
        if ip:
            from ipaddress import IPv4Address, IPv4Network

            try:
                a = IPv4Address(ip)
            except ValueError:
                return None
            for _, net, vlan in self.lans:
                try:
                    if vlan and a in IPv4Network(net):
                        return vlan
                except ValueError:
                    continue
        return None

    def scope_ips(self, f) -> set[str] | None:  # noqa: ANN001 - ReportFilter
        """IPs selected by the device filters (ip, mac, user, vlan); None = no device filter."""
        if not any((f.ip, f.mac, f.user, f.vlan_id)):
            return None
        ips: set[str] = set()
        for d in self.devices:
            if f.mac and d.mac.lower() != f.mac.lower():
                continue
            if f.user and d.user_name.lower() != f.user.lower():
                continue
            if f.vlan_id and self.vlan_of(d.ip or d.last_ip, d) != f.vlan_id:
                continue
            if f.ip and f.ip not in (d.ip, d.last_ip):
                continue
            ips.update(x for x in (d.ip, d.last_ip) if x)
        if f.ip and not (f.mac or f.user or f.vlan_id):
            ips.add(f.ip)  # an IP that is not in the inventory can still be reported on
        return ips


def _load_events(session: Session, start: datetime, end: datetime) -> tuple[list[_Ev], bool]:
    stmt = (select(EventRow.timestamp, EventRow.type, EventRow.severity, EventRow.ip, EventRow.mac, EventRow.description,
                   EventRow.metadata_)
            .where(EventRow.timestamp >= start, EventRow.timestamp < end).order_by(EventRow.timestamp).limit(MAX_EVENTS + 1))
    out = [_Ev(t, ty, sev, ip or (m or {}).get("ip"), mac, desc, m or {}) for t, ty, sev, ip, mac, desc, m in session.execute(stmt)]
    truncated = len(out) > MAX_EVENTS
    return out[:MAX_EVENTS], truncated


def _threat_match(e: _Ev, needle: str | None) -> bool:
    if not needle:
        return True
    n = needle.lower()
    m = e.metadata
    return n in e.description.lower() or n == str(m.get("sid", "")) or n in str(m.get("signature") or "").lower() \
        or n == str(m.get("sha256") or "").lower()


_RESPONSE = {"isolated": "equipo aislado", "blocked": "IP bloqueada", "ioc": "IOC añadido", "alerted": "alerta"}
_STATUS = {"authorized": "autorizado", "unknown": "desconocido", "blocked": "bloqueado", "quarantined": "cuarentena"}


def _responses(actions: list[str]) -> str:
    return ", ".join(f"(simulación) {_RESPONSE.get(a[6:], a[6:])}" if a.startswith("would_") else _RESPONSE.get(a, a)
                     for a in actions)


def _fmt_mb(v: float | None) -> float | None:
    return round(v / 1e6, 1) if v is not None else None


def build_report(session: Session, spec: ReportSpec, sources: Sources, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    start, end = spec.window(now)
    f = spec.filter
    inv = _Inventory(session)
    scope = inv.scope_ips(f)
    events, truncated = _load_events(session, start, end)
    if scope is not None:
        events = [e for e in events if (e.ip in scope) or (f.mac and e.mac and e.mac.lower() == f.mac.lower())]
    secs = end.timestamp() - start.timestamp()

    traffic: dict[str, dict[str, float]] | None = None
    traffic_error = None
    need_traffic = {Section.SUMMARY, Section.DEVICES, Section.USERS, Section.VLANS} & set(spec.sections)
    if need_traffic:
        if sources.prometheus is None:
            traffic_error = "Prometheus no configurado"
        else:
            try:
                traffic = sources.prometheus.device_bytes(start.timestamp(), end.timestamp())
                if scope is not None:
                    traffic = {ip: v for ip, v in traffic.items() if ip in scope}
            except SourceUnavailable as exc:
                traffic_error = str(exc)

    ctx = _Ctx(session, spec, inv, scope, events, traffic, traffic_error, sources, start, end, secs)
    sections = []
    for sid in spec.sections:
        try:
            sections.append(BUILDERS[sid](ctx))
        except SourceUnavailable as exc:
            sections.append(_unavailable(sid, str(exc)))
    return {
        "name": spec.name,
        "generated_at": now.isoformat(),
        "period": {"type": spec.period.value, "from": start.isoformat(), "to": end.isoformat(), "timezone": spec.timezone},
        "filter": f.active(),
        "events_considered": len(events),
        "truncated": truncated,
        "sections": sections,
    }


@dataclass
class _Ctx:
    session: Session
    spec: ReportSpec
    inv: _Inventory
    scope: set[str] | None
    events: list[_Ev]
    traffic: dict[str, dict[str, float]] | None
    traffic_error: str | None
    sources: Sources
    start: datetime
    end: datetime
    secs: float


# ---------------------------------------------------------------------------- sections


def _summary(c: _Ctx) -> dict:
    by_type = Counter(e.type for e in c.events)
    by_sev = Counter(e.severity for e in c.events)
    cats = Counter()
    for e in c.events:
        try:
            cat = classify(Event(type=e.type, severity=Severity(e.severity), source="db", description=e.description,
                                 metadata=e.metadata))
        except ValueError:
            cat = None
        if cat is not None:
            cats[cat] += 1
    rows = [
        {"metric": "Eventos totales", "value": len(c.events)},
        {"metric": "Críticos", "value": by_sev.get("critical", 0)},
        {"metric": "Altos", "value": by_sev.get("high", 0)},
        {"metric": "Advertencias", "value": by_sev.get("warning", 0)},
    ]
    rows += [{"metric": CATEGORY_LABEL[cat], "value": cats.get(cat, 0)} for cat in Category if cat != Category.SYSTEM]
    rows.append({"metric": "Equipos nuevos desconocidos", "value": by_type.get("device.unknown", 0)})
    notif = c.session.execute(
        select(NotificationRow.status).where(NotificationRow.created_at >= c.start, NotificationRow.created_at < c.end)
    ).scalars().all()
    rows.append({"metric": "Notificaciones enviadas", "value": sum(1 for s in notif if s == "sent")})
    rows.append({"metric": "Notificaciones fallidas", "value": sum(1 for s in notif if s == "failed")})
    if c.traffic is not None:
        rows.append({"metric": "Tráfico LAN descargado (MB)", "value": _fmt_mb(sum(v["down"] for v in c.traffic.values()))})
        rows.append({"metric": "Tráfico LAN subido (MB)", "value": _fmt_mb(sum(v["up"] for v in c.traffic.values()))})
    note = None if c.traffic is not None else f"Tráfico no disponible: {c.traffic_error}"
    return _section(Section.SUMMARY, [_col("metric", "Indicador"), _col("value", "Valor", "number")], rows, note=note)


def _threats(c: _Ctx) -> dict:
    groups: dict[str, dict] = {}
    for e in c.events:
        if e.type not in THREAT_TYPES or not _threat_match(e, c.spec.filter.threat):
            continue
        m = e.metadata
        if e.type in ("ids.alert", "ids.alert_summary", "ioc.hit"):
            name = e.description.split(" (")[0] if e.type != "ids.alert_summary" else re.sub(r"^\d+ alertas '([^']*)'.*", r"\1", e.description)
            key = f"sid:{m.get('sid')}" if m.get("sid") else name
        else:
            name = {"security.port_scan": "Escaneo de puertos", "security.lateral_movement": "Movimiento lateral",
                    "device.spoofing_suspected": "Suplantación de IP/MAC"}[e.type]
            key = e.type
        g = groups.setdefault(key, {"threat": name, "sid": m.get("sid"), "category": m.get("category") or e.type,
                                    "severity": e.severity, "count": 0, "blocked": 0, "devices": set(), "last": e.timestamp})
        n = m.get("count", 1) if e.type == "ids.alert_summary" else 1
        g["count"] += n
        if m.get("ids_action") == "blocked":
            g["blocked"] += n
        if e.ip:
            g["devices"].add(e.ip)
        g["last"] = max(g["last"], e.timestamp)
        if ["info", "warning", "high", "critical"].index(e.severity) > ["info", "warning", "high", "critical"].index(g["severity"]):
            g["severity"] = e.severity
    rows = sorted(groups.values(), key=lambda g: g["count"], reverse=True)[:TOP * 2]
    for g in rows:
        g["devices"] = len(g["devices"])
        g["last"] = g["last"].isoformat()
    return _section(Section.THREATS, [
        _col("threat", "Amenaza"), _col("sid", "SID"), _col("category", "Categoría"), _col("severity", "Severidad", "severity"),
        _col("count", "Eventos", "number"), _col("blocked", "Bloqueados (IPS)", "number"), _col("devices", "Equipos", "number"),
        _col("last", "Último", "datetime"),
    ], rows, chart=("threat", "count"))


def _malware(c: _Ctx) -> dict:
    rows = []
    for e in c.events:
        if e.type not in MALWARE_TYPES or not _threat_match(e, c.spec.filter.threat):
            continue
        m = e.metadata
        d = c.inv.by_ip.get(e.ip or "")
        kind = {"file.malware": "Malware", "sandbox.malicious": "Malware (sandbox)", "security.ransomware_suspected": "Ransomware",
                "file.suspicious": "Sospechoso", "file.blocked": "Bloqueado por política"}[e.type]
        rows.append({
            "timestamp": e.timestamp.isoformat(), "kind": kind, "severity": e.severity,
            "device": (d.hostname if d and d.hostname else None) or e.ip, "ip": e.ip,
            "file": m.get("filename") or "", "signature": m.get("signature") or (f"score {m['score']}" if "score" in m else ""),
            "sha256": m.get("sha256") or "",
            "response": _responses(m.get("response") or []) or ("cuarentena" if m.get("quarantined") else ""),
            "detail": e.description if e.type == "security.ransomware_suspected" else "",
        })
    rows.sort(key=lambda r: r["timestamp"], reverse=True)
    return _section(Section.MALWARE, [
        _col("timestamp", "Fecha", "datetime"), _col("kind", "Tipo"), _col("severity", "Severidad", "severity"),
        _col("device", "Equipo"), _col("file", "Archivo"), _col("signature", "Firma / resultado"), _col("sha256", "SHA-256", "hash"),
        _col("response", "Respuesta"), _col("detail", "Detalle"),
    ], rows[:1000], note=f"{len(rows)} detecciones" + (" (se muestran 1000)" if len(rows) > 1000 else ""))


def _per_device(c: _Ctx) -> dict[str, dict]:
    stats: dict[str, dict] = defaultdict(lambda: {"events": 0, "critical": 0, "threats": 0, "malware": 0})
    for e in c.events:
        if not e.ip:
            continue
        s = stats[e.ip]
        s["events"] += 1
        s["critical"] += e.severity == "critical"
        s["threats"] += e.type in THREAT_TYPES
        s["malware"] += e.type in MALWARE_TYPES
    return stats


def _traffic_note(c: _Ctx) -> str | None:
    return None if c.traffic is not None else f"Tráfico no disponible: {c.traffic_error}"


def _devices(c: _Ctx) -> dict:
    stats = _per_device(c)
    ips = set(stats) | set(c.traffic or {})
    rows = []
    for ip in ips:
        d = c.inv.by_ip.get(ip)
        t = (c.traffic or {}).get(ip, {})
        rows.append({
            "device": (d.hostname if d else "") or ip, "ip": ip, "mac": d.mac if d else "", "user": d.user_name if d else "",
            "vlan": c.inv.vlan_of(ip, d), "status": _STATUS.get(d.status, d.status) if d else "no registrado",
            "down_mb": _fmt_mb(t.get("down")) if c.traffic is not None else None,
            "up_mb": _fmt_mb(t.get("up")) if c.traffic is not None else None,
            **stats.get(ip, {"events": 0, "critical": 0, "threats": 0, "malware": 0}),
        })
    rows.sort(key=lambda r: (r["down_mb"] or 0, r["events"]), reverse=True)
    return _section(Section.DEVICES, [
        _col("device", "Equipo"), _col("ip", "IP"), _col("mac", "MAC"), _col("user", "Usuario"), _col("vlan", "VLAN", "number"),
        _col("status", "Estado"), _col("down_mb", "Descarga (MB)", "number"), _col("up_mb", "Subida (MB)", "number"),
        _col("events", "Eventos", "number"), _col("critical", "Críticos", "number"), _col("threats", "Amenazas", "number"),
        _col("malware", "Malware", "number"),
    ], rows[:500], note=_traffic_note(c), chart=("device", "down_mb") if c.traffic is not None else ("device", "events"))


def _grouped(c: _Ctx, sid: Section, key_label: str, key_fn) -> dict:  # noqa: ANN001
    stats = _per_device(c)
    agg: dict = defaultdict(lambda: {"devices": set(), "events": 0, "critical": 0, "threats": 0, "malware": 0, "down": 0.0, "up": 0.0})
    for ip in set(stats) | set(c.traffic or {}):
        d = c.inv.by_ip.get(ip)
        k = key_fn(ip, d)
        a = agg[k]
        a["devices"].add(ip)
        for f in ("events", "critical", "threats", "malware"):
            a[f] += stats.get(ip, {}).get(f, 0)
        t = (c.traffic or {}).get(ip, {})
        a["down"] += t.get("down", 0.0)
        a["up"] += t.get("up", 0.0)
    rows = [{"key": k, "devices": len(a["devices"]), "events": a["events"], "critical": a["critical"], "threats": a["threats"],
             "malware": a["malware"], "down_mb": _fmt_mb(a["down"]) if c.traffic is not None else None,
             "up_mb": _fmt_mb(a["up"]) if c.traffic is not None else None} for k, a in agg.items()]
    rows.sort(key=lambda r: (r["down_mb"] or 0, r["events"]), reverse=True)
    return _section(sid, [
        _col("key", key_label), _col("devices", "Equipos", "number"), _col("down_mb", "Descarga (MB)", "number"),
        _col("up_mb", "Subida (MB)", "number"), _col("events", "Eventos", "number"), _col("critical", "Críticos", "number"),
        _col("threats", "Amenazas", "number"), _col("malware", "Malware", "number"),
    ], rows, note=_traffic_note(c), chart=("key", "down_mb") if c.traffic is not None else ("key", "events"))


def _users(c: _Ctx) -> dict:
    return _grouped(c, Section.USERS, "Usuario", lambda ip, d: (d.user_name if d and d.user_name else "(sin usuario)"))


def _vlans(c: _Ctx) -> dict:
    return _grouped(c, Section.VLANS, "VLAN", lambda ip, d: (lambda v: f"VLAN {v}" if v else "sin VLAN")(c.inv.vlan_of(ip, d)))


def _wans(c: _Ctx) -> dict:
    down = Counter()
    switches = Counter()
    for e in c.events:
        wid = e.metadata.get("wan_id")
        name = c.inv.wans.get(wid, str(wid)) if wid is not None else None
        if e.type == "wan.down" and name:
            down[name] += 1
        elif e.type in ("wan.failover", "wan.failback") and name:
            switches[name] += 1
    if c.sources.prometheus is None:
        raise SourceUnavailable("Prometheus no configurado: disponibilidad y volumen por WAN no disponibles")
    prom = c.sources.prometheus.wans(c.start.timestamp(), c.end.timestamp())
    names = set(c.inv.wans.values()) | set(prom)
    if c.spec.filter.wan:
        names = {n for n in names if n == c.spec.filter.wan}
    rows = []
    for n in sorted(names):
        p = prom.get(n, {})
        rows.append({
            "wan": n, "availability_pct": round(100 * p["availability"], 2) if "availability" in p else None,
            "down_events": down.get(n, 0), "failovers_to": switches.get(n, 0),
            "rx_gb": round(p["rx_bytes"] / 1e9, 2) if "rx_bytes" in p else None,
            "tx_gb": round(p["tx_bytes"] / 1e9, 2) if "tx_bytes" in p else None,
            "latency_ms": round(p["latency_ms"], 1) if "latency_ms" in p else None,
            "loss_pct": round(p["loss_pct"], 2) if "loss_pct" in p else None,
        })
    return _section(Section.WANS, [
        _col("wan", "WAN"), _col("availability_pct", "Disponibilidad %", "number"), _col("down_events", "Caídas", "number"),
        _col("failovers_to", "Failover hacia", "number"), _col("rx_gb", "Recibido (GB)", "number"),
        _col("tx_gb", "Enviado (GB)", "number"), _col("latency_ms", "Latencia media (ms)", "number"),
        _col("loss_pct", "Pérdida media %", "number"),
    ], rows, note="Disponibilidad = media de las muestras de salud (cada 15 s) en el periodo.", chart=("wan", "rx_gb"))


def _loki(c: _Ctx) -> Loki:
    if c.sources.loki is None:
        raise SourceUnavailable("Loki no configurado: el historial de navegación no está disponible")
    return c.sources.loki


def _nav_filters(c: _Ctx) -> dict:
    f = c.spec.filter
    out: dict = {"application": f.application, "domain": f.domain}
    if c.scope is not None:
        if len(c.scope) != 1:
            # several IPs (user/VLAN filters): query per IP would multiply requests; aggregate instead
            raise SourceUnavailable("La navegación solo se filtra por un equipo (IP/MAC); para usuario o VLAN use el reporte por equipo")
        out["ip"] = next(iter(c.scope))
    return out


def _app_categories(c: _Ctx) -> dict[str, str]:
    cats = {a.name: a.category for a in BUILTIN}
    cats.update({r.spec.get("name"): r.spec.get("category", "other") for r in c.session.scalars(select(ApplicationRow))})
    return cats


def _applications(c: _Ctx) -> dict:
    loki, flt = _loki(c), _nav_filters(c)
    s, e = c.start.timestamp(), c.end.timestamp()
    hits = loki.count_by("application", s, e, top=50, **flt)
    blocked = loki.count_by("application", s, e, top=50, blocked=True, **flt)
    cats = _app_categories(c)
    rows = [{"application": a or "sin clasificar", "category": cats.get(a, "other") if a else "sin clasificar",
             "hits": int(n), "blocked": int(blocked.get(a, 0))} for a, n in hits.items()]
    if c.spec.filter.category:
        rows = [r for r in rows if r["category"] == c.spec.filter.category]
    rows.sort(key=lambda r: r["hits"], reverse=True)
    return _section(Section.APPLICATIONS, [
        _col("application", "Aplicación"), _col("category", "Categoría"), _col("hits", "Solicitudes", "number"),
        _col("blocked", "Bloqueadas", "number"),
    ], rows, note="Solicitudes observadas por el proxy y el DNS (el tráfico que no pasa por ellos no se cuenta).",
        chart=("application", "hits"))


def _domains(c: _Ctx) -> dict:
    loki, flt = _loki(c), _nav_filters(c)
    s, e = c.start.timestamp(), c.end.timestamp()
    hits = loki.count_by("domain", s, e, top=TOP * 2, extract=True, **flt)
    blocked = loki.count_by("domain", s, e, top=TOP * 2, extract=True, blocked=True, **flt)
    rows = [{"domain": d, "hits": int(n), "blocked": int(blocked.get(d, 0))} for d, n in hits.items() if d]
    rows.sort(key=lambda r: r["hits"], reverse=True)
    top_blocked = [{"domain": d, "hits": int(hits.get(d, n)), "blocked": int(n)} for d, n in blocked.items() if d and d not in hits]
    return _section(Section.DOMAINS, [_col("domain", "Dominio"), _col("hits", "Solicitudes", "number"),
                                      _col("blocked", "Bloqueadas", "number")], rows + top_blocked, chart=("domain", "hits"))


def _categories(c: _Ctx) -> dict:
    loki, flt = _loki(c), _nav_filters(c)
    s, e = c.start.timestamp(), c.end.timestamp()
    hits = loki.count_by("application", s, e, top=200, **flt)
    blocked = loki.count_by("application", s, e, top=200, blocked=True, **flt)
    cats = _app_categories(c)
    agg: dict[str, dict] = defaultdict(lambda: {"hits": 0, "blocked": 0, "applications": 0})
    for a, n in hits.items():
        k = cats.get(a, "other") if a else "sin clasificar"
        agg[k]["hits"] += int(n)
        agg[k]["blocked"] += int(blocked.get(a, 0))
        agg[k]["applications"] += 1 if a else 0
    total = sum(v["hits"] for v in agg.values()) or 1
    rows = [{"category": k, **v, "pct": round(100 * v["hits"] / total, 1)} for k, v in agg.items()]
    if c.spec.filter.category:
        rows = [r for r in rows if r["category"] == c.spec.filter.category]
    rows.sort(key=lambda r: r["hits"], reverse=True)
    return _section(Section.CATEGORIES, [
        _col("category", "Categoría"), _col("hits", "Solicitudes", "number"), _col("pct", "%", "number"),
        _col("blocked", "Bloqueadas", "number"), _col("applications", "Aplicaciones", "number"),
    ], rows, chart=("category", "hits"))


BUILDERS = {
    Section.SUMMARY: _summary, Section.THREATS: _threats, Section.MALWARE: _malware, Section.DEVICES: _devices,
    Section.USERS: _users, Section.VLANS: _vlans, Section.WANS: _wans, Section.APPLICATIONS: _applications,
    Section.DOMAINS: _domains, Section.CATEGORIES: _categories,
}
