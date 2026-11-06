"""Human-readable notification messages (Spanish, plain text: every channel can carry it)."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from datetime import timezone, tzinfo
from zoneinfo import ZoneInfo

from fwpro.core.events import Event, Severity
from fwpro.notifications.classify import event_ip
from fwpro.notifications.models import Category

HEADLINE = {
    Category.MALWARE: "🦠 MALWARE DETECTADO",
    Category.RANSOMWARE: "🚨 POSIBLE RANSOMWARE",
    Category.SUSPICIOUS_FILE: "⚠️ ARCHIVO SOSPECHOSO",
    Category.ISOLATED: "🔒 EQUIPO AISLADO",
    Category.IDS: "🛡️ ALERTA IDS",
    Category.IPS: "⛔ ATAQUE BLOQUEADO (IPS)",
    Category.WAN_DOWN: "🔴 WAN CAÍDA",
    Category.FAILOVER: "🔁 CAMBIO DE WAN",
    Category.UNKNOWN_DEVICE: "❓ EQUIPO DESCONOCIDO",
    Category.PORT_SCAN: "🔎 ESCANEO / MOVIMIENTO LATERAL",
    Category.VPN: "🕳️ POSIBLE VPN NO AUTORIZADA",
    Category.SYSTEM: "⚙️ SISTEMA",
}

CATEGORY_LABEL = {
    Category.MALWARE: "Malware", Category.RANSOMWARE: "Ransomware", Category.SUSPICIOUS_FILE: "Archivo sospechoso",
    Category.ISOLATED: "Equipo aislado", Category.IDS: "IDS", Category.IPS: "IPS", Category.WAN_DOWN: "WAN caída",
    Category.FAILOVER: "Failover", Category.UNKNOWN_DEVICE: "Equipo desconocido", Category.PORT_SCAN: "Port scan",
    Category.VPN: "VPN no autorizada", Category.SYSTEM: "Sistema",
}

SEVERITY_LABEL = {Severity.INFO: "info", Severity.WARNING: "advertencia", Severity.HIGH: "ALTA", Severity.CRITICAL: "CRÍTICA"}

_RESPONSE = {
    "isolated": "Equipo aislado automáticamente.",
    "blocked": "IP remota bloqueada automáticamente.",
    "ioc": "Indicador añadido a la lista de bloqueo.",
    "alerted": "Alerta registrada.",
}


def zone(name: str) -> tzinfo:
    if name.upper() == "UTC":
        return timezone.utc
    try:
        return ZoneInfo(name)
    except Exception as exc:  # noqa: BLE001 - ZoneInfoNotFoundError / ValueError
        raise ValueError(f"unknown time zone {name!r}") from exc


def thousands(n: int) -> str:
    return f"{n:,}".replace(",", ".")


def minutes_text(seconds: float) -> str:
    m = max(1, round(seconds / 60))
    return "1 minuto" if m == 1 else f"{m} minutos"


@dataclass
class Message:
    title: str
    body: str
    severity: Severity
    category: str
    kind: str = "event"  # event | summary | digest | test | report
    event_ids: list[str] = field(default_factory=list)
    count: int = 1
    created: float = 0.0

    def text(self) -> str:
        return f"{self.title}\n\n{self.body}"

    def as_dict(self) -> dict:
        return {"title": self.title, "body": self.body, "severity": self.severity.value, "category": self.category,
                "kind": self.kind, "event_ids": self.event_ids, "count": self.count}


def subject(event: Event, names: dict[str, str]) -> str | None:
    ip = event_ip(event)
    name = event.device or (names.get(ip) if ip else None)
    if name and ip:
        return f"{name} ({ip})"
    return name or ip


def _response_text(event: Event) -> str | None:
    actions = event.metadata.get("response") or []
    lines = []
    for a in actions:
        if a.startswith("would_"):
            base = _RESPONSE.get(a[6:], a[6:])
            lines.append(f"(simulación) {base.replace('automáticamente', 'en modo real')}")
        elif a in _RESPONSE:
            lines.append(_RESPONSE[a])
    return " ".join(dict.fromkeys(lines)) or None


def render_event(event: Event, category: Category, names: dict[str, str], tz: tzinfo) -> Message:
    lines = [event.description]
    if (who := subject(event, names)) is not None:
        lines.append(f"Equipo: {who}")
    if event.mac or event.metadata.get("mac"):
        lines.append(f"MAC: {event.mac or event.metadata['mac']}")
    if (resp := _response_text(event)) is not None and resp not in event.description:
        lines.append(resp)
    when = event.timestamp.astimezone(tz).strftime("%d/%m/%Y %H:%M:%S")
    lines.append(f"Severidad: {SEVERITY_LABEL[event.severity]} · {when}")
    return Message(HEADLINE[category], "\n".join(lines), event.severity, category.value, event_ids=[event.id])


def render_summary(sample: Event, category: Category, count: int, span_s: float, names: dict[str, str],
                   event_ids: list[str]) -> Message:
    """Spec §40 example: one message instead of a thousand."""
    who = subject(sample, names)
    origin = f" desde {who}" if who else ""
    what = sample.description.split(" (")[0] if category in (Category.IDS, Category.IPS, Category.VPN) else CATEGORY_LABEL[category].lower()
    body = f"Se detectaron {thousands(count)} eventos más de «{what}» en {minutes_text(span_s)}{origin}."
    if (resp := _response_text(sample)) is not None:
        body += f"\n{resp}"
    return Message(f"{HEADLINE[category]} (resumen)", body, sample.severity, category.value, kind="summary",
                   event_ids=event_ids[-50:], count=count)


@dataclass
class DigestEntry:
    category: Category
    subject: str
    severity: Severity
    count: int = 0


def render_digest(entries: dict[tuple, DigestEntry], span_s: float) -> Message:
    total = sum(e.count for e in entries.values())
    worst = max((e.severity for e in entries.values()), key=lambda s: ["info", "warning", "high", "critical"].index(s.value))
    by_cat: Counter[Category] = Counter()
    for e in entries.values():
        by_cat[e.category] += e.count
    lines = [f"{thousands(total)} notificaciones retenidas por el límite de envío en {minutes_text(span_s)}:"]
    lines += [f"• {CATEGORY_LABEL[c]}: {thousands(n)}" for c, n in by_cat.most_common()]
    top = sorted(entries.values(), key=lambda e: e.count, reverse=True)[:5]
    lines.append("Principales orígenes:")
    lines += [f"• {e.subject or 'sin equipo'} — {CATEGORY_LABEL[e.category]} × {thousands(e.count)}" for e in top]
    lines.append("Detalle completo en el dashboard (Eventos).")
    return Message("📋 RESUMEN DE ALERTAS", "\n".join(lines), worst, "digest", kind="digest", count=total)
