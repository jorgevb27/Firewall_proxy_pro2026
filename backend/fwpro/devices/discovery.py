"""Device discovery from the gateway's neighbor (ARP) table, with change and spoofing detection.

Rules (spec §7):
  * unseen MAC                                   -> new UNKNOWN device, `device.unknown`
  * known MAC with a different IP than its reserved one -> `device.ip_changed`
    (with ip_mac binding this device has just lost Internet access, which is intended)
  * IP observed with a MAC other than the device that holds the IP:
        holder authorized                        -> `device.spoofing_suspected` (high)
        otherwise                                -> `device.ip_conflict`
  * one MAC answering for several IPs in one snapshot -> `device.mac_multiple_ips`
    (routers, hypervisors and proxy-ARP do this legitimately, hence only a warning)
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from fwpro.core.events import Event, Severity
from fwpro.database.models import Device, DeviceObservation
from fwpro.state.models import DeviceStatus, normalize_mac


@dataclass(frozen=True)
class Observation:
    ip: str
    mac: str
    interface: str | None = None


def _event(type_: str, severity: Severity, description: str, device: Device | None, ip: str, mac: str, **meta) -> Event:
    return Event(
        type=type_,
        severity=severity,
        source="discovery",
        device=(device.hostname or None) if device else None,
        ip=ip,
        mac=mac,
        description=description,
        metadata=meta,
    )


def ingest(session: Session, observations: Iterable[Observation], now: datetime | None = None) -> list[Event]:
    now = now or datetime.now(timezone.utc)
    obs = [Observation(o.ip, normalize_mac(o.mac), o.interface) for o in observations]
    events: list[Event] = []

    by_mac = {d.mac: d for d in session.scalars(select(Device))}
    holders = {d.ip: d for d in by_mac.values() if d.ip}

    ips_per_mac: dict[str, set[str]] = defaultdict(set)
    for o in obs:
        ips_per_mac[o.mac].add(o.ip)

    for o in obs:
        device = by_mac.get(o.mac)
        if device is None:
            device = Device(mac=o.mac, last_ip=o.ip, interface=o.interface, status=DeviceStatus.UNKNOWN.value,
                            first_seen=now, last_seen=now)
            session.add(device)
            session.flush()
            by_mac[o.mac] = device
            session.add(DeviceObservation(device_id=device.id, kind="first_seen", ip=o.ip, mac=o.mac, observed_at=now))
            events.append(_event("device.unknown", Severity.WARNING, f"Nuevo equipo desconocido {o.mac} ({o.ip})",
                                 device, o.ip, o.mac, interface=o.interface))
        else:
            if device.ip and device.ip != o.ip and device.last_ip != o.ip:
                session.add(DeviceObservation(device_id=device.id, kind="ip_changed", ip=o.ip, mac=o.mac,
                                              detail={"reserved_ip": device.ip, "previous_ip": device.last_ip}, observed_at=now))
                events.append(_event("device.ip_changed", Severity.WARNING,
                                     f"{device.hostname or o.mac} usa {o.ip} en lugar de {device.ip}",
                                     device, o.ip, o.mac, reserved_ip=device.ip))
            device.last_ip = o.ip
            device.last_seen = now
            if o.interface:
                device.interface = o.interface

        holder = holders.get(o.ip)
        if holder is not None and holder.mac != o.mac:
            authorized = holder.status == DeviceStatus.AUTHORIZED.value
            kind = "spoofing_suspected" if authorized else "ip_conflict"
            session.add(DeviceObservation(device_id=device.id, kind=kind, ip=o.ip, mac=o.mac,
                                          detail={"holder_mac": holder.mac}, observed_at=now))
            events.append(_event(
                f"device.{kind}",
                Severity.HIGH if authorized else Severity.WARNING,
                f"IP {o.ip} reservada para {holder.hostname or holder.mac} observada con MAC {o.mac}",
                device, o.ip, o.mac, holder_mac=holder.mac,
            ))

    for mac, ips in ips_per_mac.items():
        if len(ips) > 1:
            events.append(_event("device.mac_multiple_ips", Severity.WARNING,
                                 f"MAC {mac} responde por {len(ips)} IPs", by_mac.get(mac), sorted(ips)[0], mac, ips=sorted(ips)))

    session.flush()
    return events
