"""Monitoring / real time (spec §18, §19, §47, §59) and the Prometheus endpoint."""

import hmac
import time

from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from fastapi.responses import PlainTextResponse
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from fwpro.agent.client import AgentClient, AgentUnavailable
from fwpro.api.deps import AppContext, ctx, get_agent, get_session, require
from fwpro.database.models import Device, DeviceObservation, EventRow, User
from fwpro.monitoring.overview import build_overview, device_rows
from fwpro.monitoring.prometheus import render_prometheus

router = APIRouter(tags=["monitoring"])
Read = Depends(require("events:read"))


def _ensure_live(c: AppContext) -> None:
    """Use the poller's cache when fresh; otherwise pull once (e.g. poller disabled)."""
    max_age = max(c.settings.monitor_poll_s * 2, 10)
    if not c.live.fresh(max_age):
        try:
            c.live.refresh(c.agent)
        except AgentUnavailable:
            pass  # reported in the payload as live.available = false


@router.get("/api/monitoring/overview")
def overview(_: User = Read, session: Session = Depends(get_session), c: AppContext = Depends(ctx)) -> dict:
    _ensure_live(c)
    return build_overview(session, c.live)


@router.get("/api/monitoring/history")
def history(_: User = Read, agent: AgentClient = Depends(get_agent), minutes: int = Query(default=30, ge=1, le=60)) -> list[dict]:
    try:
        return agent.metrics_history(minutes)
    except AgentUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc


@router.get("/api/monitoring/devices")
def devices(_: User = Read, session: Session = Depends(get_session), c: AppContext = Depends(ctx),
            online: bool | None = None, q: str | None = Query(default=None, max_length=64)) -> list[dict]:
    _ensure_live(c)
    with c.live.lock:
        live = list(c.live.devices)
    rows = device_rows(session, live)
    if online is not None:
        rows = [r for r in rows if r["online"] == online]
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in (r["ip"] or "") or ql in (r["mac"] or "") or ql in (r["hostname"] or "").lower()]
    return sorted(rows, key=lambda r: (r["down_bps"] or 0) + (r["up_bps"] or 0), reverse=True)


@router.get("/api/monitoring/devices/{device_id}")
def device_detail(device_id: int, _: User = Read, session: Session = Depends(get_session),
                  agent: AgentClient = Depends(get_agent)) -> dict:
    d = session.get(Device, device_id)
    if d is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "device not found")
    ip = d.ip or d.last_ip
    live, live_error = None, None
    if ip:
        try:
            live = agent.metrics_device(ip)
        except AgentUnavailable as exc:
            live_error = str(exc)
    events = session.scalars(
        select(EventRow).where(or_(EventRow.mac == d.mac, EventRow.ip == ip)).order_by(EventRow.timestamp.desc()).limit(50)
    )
    history = session.scalars(
        select(DeviceObservation).where(DeviceObservation.device_id == d.id).order_by(DeviceObservation.id.desc()).limit(50)
    )
    return {
        "device": {"id": d.id, "mac": d.mac, "ip": d.ip, "last_ip": d.last_ip, "hostname": d.hostname,
                   "user_name": d.user_name, "vlan_id": d.vlan_id, "interface": d.interface, "status": d.status,
                   "vendor": d.vendor, "switch": d.switch, "switch_port": d.switch_port,
                   "down_kbps": d.down_kbps, "up_kbps": d.up_kbps,
                   "first_seen": d.first_seen, "last_seen": d.last_seen},
        "live": live,
        "live_error": live_error,
        "events": [{"timestamp": e.timestamp, "type": e.type, "severity": e.severity, "description": e.description}
                   for e in events],
        "history": [{"kind": h.kind, "ip": h.ip, "observed_at": h.observed_at, "detail": h.detail} for h in history],
    }


@router.get("/metrics", response_class=PlainTextResponse, include_in_schema=False)
def prometheus(session: Session = Depends(get_session), c: AppContext = Depends(ctx),
               authorization: str = Header(default="")) -> str:
    token = c.settings.metrics_token.get_secret_value()
    if not token:
        raise HTTPException(status.HTTP_404_NOT_FOUND)
    scheme, _, supplied = authorization.partition(" ")
    if scheme.lower() != "bearer" or not hmac.compare_digest(supplied.encode(), token.encode()):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED)
    _ensure_live(c)
    with c.live.lock:
        devices = list(c.live.devices)
    return render_prometheus(build_overview(session, c.live), time.time(), devices)
