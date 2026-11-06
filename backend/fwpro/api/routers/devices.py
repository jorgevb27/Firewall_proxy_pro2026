"""Device inventory (spec §7, §19). Status changes take effect on the next config apply."""

from __future__ import annotations

from datetime import datetime
from ipaddress import IPv4Address

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field, ValidationError, field_validator
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from fwpro.agent.client import AgentClient, AgentUnavailable
from fwpro.api.deps import AppContext, client_ip, ctx, get_agent, get_session, require
from fwpro.audit import service as audit
from fwpro.database import settings as settings_repo
from fwpro.database.models import Device, DeviceObservation, PbrRuleRow, ProxyRuleRow, User, WanRow
from fwpro.devices.discovery import Observation, ingest
from fwpro.state.models import DeviceStatus, PbrRule, ProxyRule, normalize_mac

router = APIRouter(prefix="/api/devices", tags=["devices"])
Read, Write = Depends(require("devices:read")), Depends(require("devices:write"))


class DeviceOut(BaseModel):
    id: int
    mac: str
    ip: str | None
    last_ip: str | None
    hostname: str
    vendor: str
    user_name: str
    vlan_id: int | None
    interface: str | None
    switch: str
    switch_port: str
    status: DeviceStatus
    down_kbps: int | None = None
    up_kbps: int | None = None
    notes: str
    first_seen: datetime
    last_seen: datetime | None

    model_config = {"from_attributes": True}


class DeviceIn(BaseModel):
    mac: str
    ip: IPv4Address | None = None
    hostname: str = Field(default="", max_length=64, pattern=r"^[A-Za-z0-9 _.,:/()#\-]*$")
    vendor: str = Field(default="", max_length=64)
    user_name: str = Field(default="", max_length=64)
    vlan_id: int | None = Field(default=None, ge=1, le=4094)
    switch: str = Field(default="", max_length=64)
    switch_port: str = Field(default="", max_length=32)
    status: DeviceStatus = DeviceStatus.UNKNOWN
    notes: str = Field(default="", max_length=2000)

    @field_validator("mac")
    @classmethod
    def _mac(cls, v: str) -> str:
        return normalize_mac(v)


def _get(session: Session, device_id: int) -> Device:
    device = session.get(Device, device_id)
    if device is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "device not found")
    return device


def _snapshot(d: Device) -> dict:
    return {"mac": d.mac, "ip": d.ip, "hostname": d.hostname, "status": d.status}


def _check_ip_free(session: Session, ip: str | None, device_id: int | None) -> None:
    if ip is None:
        return
    other = session.scalar(select(Device).where(Device.ip == ip, Device.id != (device_id or 0)))
    if other is not None:
        raise HTTPException(status.HTTP_409_CONFLICT, f"IP {ip} is already reserved for {other.mac}")


@router.get("", response_model=list[DeviceOut])
def list_devices(
    _: User = Read,
    session: Session = Depends(get_session),
    status_: DeviceStatus | None = Query(default=None, alias="status"),
    q: str | None = Query(default=None, max_length=64, description="search MAC, IP or hostname"),
    limit: int = Query(default=500, le=5000),
    offset: int = 0,
):
    stmt = select(Device).order_by(Device.id).limit(limit).offset(offset)
    if status_:
        stmt = stmt.where(Device.status == status_.value)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(or_(Device.mac.like(like), Device.ip.like(like), Device.last_ip.like(like), Device.hostname.ilike(like)))
    return session.scalars(stmt).all()


@router.get("/{device_id}", response_model=DeviceOut)
def get_device(device_id: int, _: User = Read, session: Session = Depends(get_session)):
    return _get(session, device_id)


@router.get("/{device_id}/history")
def device_history(device_id: int, _: User = Read, session: Session = Depends(get_session)) -> list[dict]:
    _get(session, device_id)
    rows = session.scalars(
        select(DeviceObservation).where(DeviceObservation.device_id == device_id).order_by(DeviceObservation.id.desc()).limit(200)
    )
    return [{"kind": r.kind, "ip": r.ip, "mac": r.mac, "detail": r.detail, "observed_at": r.observed_at} for r in rows]


@router.post("", response_model=DeviceOut, status_code=201)
def create_device(body: DeviceIn, request: Request, user: User = Write, session: Session = Depends(get_session)):
    if session.scalar(select(Device).where(Device.mac == body.mac)):
        raise HTTPException(status.HTTP_409_CONFLICT, "a device with this MAC already exists")
    ip = str(body.ip) if body.ip else None
    _check_ip_free(session, ip, None)
    device = Device(**body.model_dump(exclude={"ip", "status"}), ip=ip, status=body.status.value)
    session.add(device)
    session.flush()
    audit.record(session, username=user.username, source_ip=client_ip(request), action="device.create",
                 target=f"device:{device.mac}", after=_snapshot(device))
    session.commit()
    return device


@router.put("/{device_id}", response_model=DeviceOut)
def update_device(device_id: int, body: DeviceIn, request: Request, user: User = Write, session: Session = Depends(get_session)):
    device = _get(session, device_id)
    before = _snapshot(device)
    ip = str(body.ip) if body.ip else None
    _check_ip_free(session, ip, device.id)
    for field, value in body.model_dump(exclude={"ip", "status"}).items():
        setattr(device, field, value)
    device.ip, device.status = ip, body.status.value
    audit.record(session, username=user.username, source_ip=client_ip(request), action="device.update",
                 target=f"device:{device.mac}", before=before, after=_snapshot(device))
    session.commit()
    return device


def _set_status(new: DeviceStatus):
    def endpoint(device_id: int, request: Request, user: User = Write, session: Session = Depends(get_session)):
        device = _get(session, device_id)
        before = _snapshot(device)
        if new == DeviceStatus.AUTHORIZED and device.ip is None:
            if device.last_ip is None:
                raise HTTPException(status.HTTP_409_CONFLICT, "device has no IP: set a reserved IP before authorizing")
            _check_ip_free(session, device.last_ip, device.id)
            device.ip = device.last_ip  # reserve the observed IP
        device.status = new.value
        audit.record(session, username=user.username, source_ip=client_ip(request), action=f"device.{new.value}",
                     target=f"device:{device.mac}", before=before, after=_snapshot(device))
        session.commit()
        return device

    return endpoint


for _status, _path in (
    (DeviceStatus.AUTHORIZED, "authorize"),
    (DeviceStatus.BLOCKED, "block"),
    (DeviceStatus.QUARANTINED, "quarantine"),
    (DeviceStatus.UNKNOWN, "reset"),
):
    router.add_api_route(f"/{{device_id}}/{_path}", _set_status(_status), methods=["POST"], response_model=DeviceOut,
                         summary=f"Set device status to {_status.value} (effective on next apply)")


@router.delete("/{device_id}", status_code=204)
def delete_device(device_id: int, request: Request, user: User = Write, session: Session = Depends(get_session)):
    device = _get(session, device_id)
    audit.record(session, username=user.username, source_ip=client_ip(request), action="device.delete",
                 target=f"device:{device.mac}", before=_snapshot(device))
    session.delete(device)
    session.commit()


@router.post("/discover")
def discover(request: Request, user: User = Write, session: Session = Depends(get_session),
             agent: AgentClient = Depends(get_agent), c: AppContext = Depends(ctx)) -> dict:
    """Import the gateway's ARP table: new devices appear as UNKNOWN (no Internet)."""
    try:
        neighbors = agent.neighbors()
    except AgentUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    events = ingest(session, [Observation(n["ip"], n["mac"], n.get("interface")) for n in neighbors])
    audit.record(session, username=user.username, source_ip=client_ip(request), action="device.discover",
                 target="devices", detail=f"{len(neighbors)} neighbors, {len(events)} events")
    session.commit()
    for event in events:
        c.bus.publish(event)
    return {"neighbors": len(neighbors), "events": [e.model_dump(mode="json") for e in events]}


# ---------------------------------------------------------------------------- per-device actions (spec §19)


class WanChoice(BaseModel):
    wan_id: int | None = None  # None removes the device-specific WAN


class BlockTarget(BaseModel):
    domain: str | None = Field(default=None, max_length=253)
    application: str | None = Field(default=None, max_length=32)


def _device_ip(device: Device) -> str:
    if not device.ip:
        raise HTTPException(status.HTTP_409_CONFLICT, "the device needs a reserved IP for per-device policies")
    return device.ip


def _next_id(session: Session, row_cls) -> int:
    return (session.scalar(select(func.max(row_cls.id))) or 0) + 1


@router.post("/{device_id}/wan")
def set_device_wan(device_id: int, body: WanChoice, request: Request, user: User = Write,
                   session: Session = Depends(get_session)) -> dict:
    """Pin one device to a WAN with a PBR rule (effective on next apply)."""
    device = _get(session, device_id)
    ip = _device_ip(device)
    tag = f"device {device.mac}"
    existing = next((r for r in session.scalars(select(PbrRuleRow)) if r.spec.get("comment") == tag), None)
    before = dict(existing.spec) if existing else None
    if body.wan_id is None:
        if existing:
            session.delete(existing)
        after = None
    else:
        if session.get(WanRow, body.wan_id) is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "WAN not found")
        rid = existing.id if existing else _next_id(session, PbrRuleRow)
        spec = PbrRule(id=rid, order=5, src=f"{ip}/32", wan_id=body.wan_id, comment=tag).model_dump(mode="json")
        if existing:
            existing.spec = spec
        else:
            session.add(PbrRuleRow(id=rid, spec=spec))
        after = spec
    audit.record(session, username=user.username, source_ip=client_ip(request), action="device.set_wan",
                 target=f"device:{device.mac}", before=before, after=after)
    session.commit()
    return {"pbr_rule": after, "pending_apply": True}



@router.post("/{device_id}/block-site")
def block_for_device(device_id: int, body: BlockTarget, request: Request, user: User = Write,
                     session: Session = Depends(get_session)) -> dict:
    """Deny one domain or application for this device through the proxy (effective on next apply)."""
    device = _get(session, device_id)
    ip = _device_ip(device)
    if bool(body.domain) == bool(body.application):
        raise HTTPException(422, "give exactly one of domain or application")
    rid = _next_id(session, ProxyRuleRow)
    try:
        rule = ProxyRule(
            id=rid, order=5, src_networks=[f"{ip}/32"], action="deny", comment=f"device {device.mac}",
            domains=[body.domain] if body.domain else [], applications=[body.application] if body.application else [],
        )
    except ValidationError as exc:
        raise HTTPException(422, exc.errors(include_url=False, include_context=False)) from exc
    session.add(ProxyRuleRow(id=rid, spec=rule.model_dump(mode="json")))
    audit.record(session, username=user.username, source_ip=client_ip(request), action="device.block_site",
                 target=f"device:{device.mac}", after=rule.model_dump(mode="json"))
    session.commit()
    proxy = settings_repo.get_raw(session, settings_repo.PROXY) or {}
    warning = None if proxy.get("enabled") else "the proxy is disabled: this rule takes effect once it is enabled"
    return {"proxy_rule": rule.model_dump(mode="json"), "pending_apply": True, "warning": warning}

class Limits(BaseModel):
    """Bandwidth limit in kbit/s; None removes that direction's limit."""

    down_kbps: int | None = Field(default=None, ge=64, le=10_000_000)
    up_kbps: int | None = Field(default=None, ge=64, le=10_000_000)


@router.post("/{device_id}/limit", response_model=DeviceOut)
def set_device_limit(device_id: int, body: Limits, request: Request, user: User = Write,
                     session: Session = Depends(get_session)):
    """Limit the device's download/upload speed (tc HTB on the gateway, effective on next apply)."""
    device = _get(session, device_id)
    if (body.down_kbps or body.up_kbps) and not device.ip:
        raise HTTPException(status.HTTP_409_CONFLICT, "the device needs a reserved IP to be rate limited")
    before = {"down_kbps": device.down_kbps, "up_kbps": device.up_kbps}
    device.down_kbps, device.up_kbps = body.down_kbps, body.up_kbps
    audit.record(session, username=user.username, source_ip=client_ip(request), action="device.limit",
                 target=f"device:{device.mac}", before=before, after=body.model_dump())
    session.commit()
    return device