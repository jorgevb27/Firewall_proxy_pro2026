"""DHCP leases (live, from the agent) and IP reservations. Settings live in network.py."""

from __future__ import annotations

from ipaddress import IPv4Address, IPv4Network

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from fwpro.agent.client import AgentClient, AgentUnavailable
from fwpro.api.deps import client_ip, get_agent, get_session, require
from fwpro.audit import service as audit
from fwpro.backup.builder import _safe_label
from fwpro.database.models import Device, LanRow, User
from fwpro.state.models import DeviceStatus, normalize_mac

router = APIRouter(prefix="/api/dhcp", tags=["dhcp"])


@router.get("/leases")
def leases(_: User = Depends(require("devices:read")), session: Session = Depends(get_session),
           agent: AgentClient = Depends(get_agent)) -> dict:
    try:
        live = agent.dhcp_leases()
    except AgentUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    macs = [l["mac"] for l in live["leases"]]
    known = {d.mac: d for d in session.scalars(select(Device).where(Device.mac.in_(macs)))}
    rows = []
    for lease in live["leases"]:
        d = known.get(lease["mac"])
        rows.append({**lease, "device_id": d.id if d else None, "status": d.status if d else "unregistered",
                     "name": d.hostname if d else "", "reserved_ip": d.ip if d else None})
    return {"active": live["active"], "leases": rows}


class Reservation(BaseModel):
    mac: str
    ip: IPv4Address
    hostname: str = Field(default="", max_length=64)

    @field_validator("mac")
    @classmethod
    def _mac(cls, v: str) -> str:
        return normalize_mac(v)


@router.post("/reserve")
def reserve(body: Reservation, request: Request, user: User = Depends(require("devices:write")),
            session: Session = Depends(get_session)) -> dict:
    """Authorize a device and fix its IP (effective on the next apply)."""
    lans = [r.spec for r in session.scalars(select(LanRow))]
    lan = next((l for l in lans if body.ip in IPv4Network(l["network"])), None)
    if lan is None:
        raise HTTPException(422, f"la IP {body.ip} no pertenece a ninguna red interna")
    net = IPv4Network(lan["network"])
    if str(body.ip) == lan["gateway"] or body.ip in (net.network_address, net.broadcast_address):
        raise HTTPException(422, f"la IP {body.ip} no se puede asignar a un equipo")
    ip = str(body.ip)
    other = session.scalar(select(Device).where(Device.ip == ip, Device.mac != body.mac))
    if other is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, f"la IP {ip} ya está reservada para {other.hostname or other.mac}")
    device = session.scalar(select(Device).where(Device.mac == body.mac))
    before = None
    if device is None:
        device = Device(mac=body.mac)
        session.add(device)
    else:
        if device.status in (DeviceStatus.BLOCKED, DeviceStatus.QUARANTINED):
            raise HTTPException(status.HTTP_409_CONFLICT, "el equipo está bloqueado o en cuarentena: cámbialo antes en Equipos")
        before = {"ip": device.ip, "status": device.status, "hostname": device.hostname}
    device.ip, device.status = ip, DeviceStatus.AUTHORIZED.value
    device.hostname = _safe_label(body.hostname) or device.hostname or ""
    session.flush()
    after = {"ip": device.ip, "status": device.status, "hostname": device.hostname}
    audit.record(session, username=user.username, source_ip=client_ip(request), action="dhcp.reserve",
                 target=f"device:{device.mac}", before=before, after=after)
    session.commit()
    return {"id": device.id, "mac": device.mac, **after}
