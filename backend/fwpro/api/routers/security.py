"""Security Center (spec §48): IDS/IPS status, incidents with workflow states, isolated devices,
blocked IPs, manual isolation (spec §29 "AISLAR EQUIPO") and signature updates (spec §33)."""

from collections import Counter
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from fwpro.agent.client import AgentClient, AgentUnavailable
from fwpro.api.deps import client_ip, get_agent, get_session, require
from fwpro.audit import service as audit
from fwpro.database.models import Device, EventRow, User

router = APIRouter(prefix="/api/security", tags=["security"])
Read, Respond = Depends(require("security:read")), Depends(require("security:respond"))

SECURITY_PREFIXES = ("ids.", "security.", "device.spoofing", "device.ip_conflict", "auth.locked")
INCIDENT_STATES = ("new", "investigating", "contained", "resolved", "ignored")


def _security_filter():
    return or_(*(EventRow.type.startswith(p) for p in SECURITY_PREFIXES))


def _agent(fn):
    try:
        return fn()
    except AgentUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc


@router.get("/overview")
def overview(_: User = Read, session: Session = Depends(get_session), agent: AgentClient = Depends(get_agent)) -> dict:
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    window = (_security_filter(), EventRow.timestamp >= since)
    # Aggregated in SQL: loading every event of the day as objects cost ~300 ms with a busy IDS and
    # blocked the single API process for everyone (phase 8 load test).

    def grouped(col) -> Counter:  # noqa: ANN001
        return Counter(dict(session.execute(select(col, func.count()).where(*window).group_by(col)).all()))

    by_sev, by_state, by_type = grouped(EventRow.severity), grouped(EventRow.status), grouped(EventRow.type)
    sigs = Counter()
    for desc, n in session.execute(select(EventRow.description, func.count()).where(*window, EventRow.type == "ids.alert")
                                   .group_by(EventRow.description).order_by(func.count().desc()).limit(16)):
        meta = session.scalar(select(EventRow.metadata_).where(*window, EventRow.description == desc).limit(1)) or {}
        if meta.get("sid"):
            sigs[f"{meta['sid']} · {desc.split(' (')[0]}"] += n
    try:
        agent_status, agent_error = agent.security_status(), None
    except AgentUnavailable as exc:
        agent_status, agent_error = None, str(exc)
    names = {}
    for d in session.scalars(select(Device)):
        for ip in (d.ip, d.last_ip):
            if ip:
                names.setdefault(ip, {"id": d.id, "hostname": d.hostname})
    if agent_status:
        for kind in ("isolated", "blocked"):
            for e in agent_status["dynamic"].get(kind, []):
                e["device"] = names.get(e["ip"])
    return {
        "window_hours": 24,
        "by_severity": {s: by_sev.get(s, 0) for s in ("critical", "high", "warning", "info")},
        "by_state": {s: by_state.get(s, 0) for s in INCIDENT_STATES},
        "ids_alerts": by_type.get("ids.alert", 0),
        "lateral_movement": by_type.get("security.lateral_movement", 0),
        "port_scans": by_type.get("security.port_scan", 0),
        "top_signatures": [{"signature": s, "count": n} for s, n in sigs.most_common(8) if s],
        "agent": agent_status,
        "agent_error": agent_error,
    }


@router.get("/incidents")
def incidents(_: User = Read, session: Session = Depends(get_session),
              state: str | None = Query(default=None, pattern="^(new|investigating|contained|resolved|ignored)$"),
              severity: str | None = Query(default=None, pattern="^(info|warning|high|critical)$"),
              limit: int = Query(default=200, le=2000)) -> list[dict]:
    stmt = select(EventRow).where(_security_filter()).order_by(EventRow.timestamp.desc()).limit(limit)
    if state:
        stmt = stmt.where(EventRow.status == state)
    if severity:
        stmt = stmt.where(EventRow.severity == severity)
    return [
        {"id": e.id, "timestamp": e.timestamp, "type": e.type, "severity": e.severity, "ip": e.ip, "device": e.device,
         "description": e.description, "status": e.status, "metadata": e.metadata_}
        for e in session.scalars(stmt)
    ]


class IncidentUpdate(BaseModel):
    status: str = Field(pattern="^(new|investigating|contained|resolved|ignored)$")
    note: str = Field(default="", max_length=1000)


@router.patch("/incidents/{event_id}")
def update_incident(event_id: str, body: IncidentUpdate, request: Request, user: User = Respond,
                    session: Session = Depends(get_session)) -> dict:
    e = session.get(EventRow, event_id)
    if e is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "incident not found")
    before = e.status
    e.status = body.status
    meta = dict(e.metadata_ or {})
    meta.setdefault("history", []).append({"at": datetime.now(timezone.utc).isoformat(), "by": user.username,
                                           "status": body.status, "note": body.note})
    e.metadata_ = meta
    audit.record(session, username=user.username, source_ip=client_ip(request), action="incident.update",
                 target=f"event:{event_id}", before={"status": before}, after={"status": body.status, "note": body.note})
    session.commit()
    return {"id": e.id, "status": e.status}


class IsolateRequest(BaseModel):
    device_id: int | None = None
    ip: str | None = Field(default=None, pattern=r"^\d{1,3}(\.\d{1,3}){3}$")
    ttl_minutes: int = Field(default=240, ge=1, le=10080)
    reason: str = Field(default="aislamiento manual", max_length=200)


def _target_ip(session: Session, body: IsolateRequest) -> str:
    if body.device_id is not None:
        d = session.get(Device, body.device_id)
        if d is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "device not found")
        ip = d.ip or d.last_ip
        if not ip:
            raise HTTPException(status.HTTP_409_CONFLICT, "the device has no known IP")
        return ip
    if body.ip:
        return body.ip
    raise HTTPException(422, "give device_id or ip")


@router.post("/isolate")
def isolate(body: IsolateRequest, request: Request, user: User = Respond, session: Session = Depends(get_session),
            agent: AgentClient = Depends(get_agent)) -> dict:
    """Immediate isolation on the gateway (no config apply): the device keeps only the servers in
    firewall.quarantine_allowed. Existing sessions are cut. Expires after ttl_minutes."""
    ip = _target_ip(session, body)
    result = _agent(lambda: agent.isolate(ip, body.ttl_minutes, body.reason, user.username))
    audit.record(session, username=user.username, source_ip=client_ip(request), action="security.isolate",
                 target=f"ip:{ip}", after={"ttl_minutes": body.ttl_minutes, "reason": body.reason})
    session.commit()
    return result


@router.post("/block")
def block(body: IsolateRequest, request: Request, user: User = Respond, session: Session = Depends(get_session),
          agent: AgentClient = Depends(get_agent)) -> dict:
    ip = _target_ip(session, body)
    result = _agent(lambda: agent.block(ip, body.ttl_minutes, body.reason, user.username))
    audit.record(session, username=user.username, source_ip=client_ip(request), action="security.block",
                 target=f"ip:{ip}", after={"ttl_minutes": body.ttl_minutes, "reason": body.reason})
    session.commit()
    return result


class ReleaseRequest(BaseModel):
    kind: str = Field(pattern="^(isolated|blocked)$")
    ip: str = Field(pattern=r"^\d{1,3}(\.\d{1,3}){3}$")


@router.post("/release")
def release(body: ReleaseRequest, request: Request, user: User = Respond, session: Session = Depends(get_session),
            agent: AgentClient = Depends(get_agent)) -> dict:
    result = _agent(lambda: agent.release(body.kind, body.ip, user.username))
    audit.record(session, username=user.username, source_ip=client_ip(request), action=f"security.release_{body.kind}",
                 target=f"ip:{body.ip}")
    session.commit()
    return result


@router.post("/rules/update")
def update_rules(request: Request, user: User = Depends(require("security:write")), session: Session = Depends(get_session),
                 agent: AgentClient = Depends(get_agent)) -> dict:
    result = _agent(agent.update_rules)
    audit.record(session, username=user.username, source_ip=client_ip(request), action="security.rules_update",
                 target="ids", result="success" if result.get("ok") else "failure", detail=result.get("error") or "")
    session.commit()
    return result


@router.get("/stats")
def stats(_: User = Read, session: Session = Depends(get_session), days: int = Query(default=7, ge=1, le=90)) -> list[dict]:
    """Security events per day and severity (for the Security Center trend chart)."""
    since = datetime.now(timezone.utc) - timedelta(days=days)
    day = func.date(EventRow.timestamp)
    rows = session.execute(
        select(day, EventRow.severity, func.count()).where(_security_filter(), EventRow.timestamp >= since)
        .group_by(day, EventRow.severity)
    ).all()
    return [{"day": str(d), "severity": s, "count": n} for d, s, n in rows]
