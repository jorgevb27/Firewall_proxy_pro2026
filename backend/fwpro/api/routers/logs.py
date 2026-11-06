"""Read access to the audit trail and the event store."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from fwpro.api.deps import get_session, require
from fwpro.database.models import AuditLog, EventRow, User

router = APIRouter(tags=["logs"])


@router.get("/api/audit")
def list_audit(
    _: User = Depends(require("audit:read")),
    session: Session = Depends(get_session),
    username: str | None = None,
    action: str | None = None,
    since: datetime | None = None,
    limit: int = Query(default=200, le=2000),
    offset: int = 0,
) -> list[dict]:
    stmt = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit).offset(offset)
    if username:
        stmt = stmt.where(AuditLog.username == username)
    if action:
        stmt = stmt.where(AuditLog.action.startswith(action))
    if since:
        stmt = stmt.where(AuditLog.timestamp >= since)
    return [
        {"id": a.id, "timestamp": a.timestamp, "username": a.username, "source_ip": a.source_ip, "action": a.action,
         "target": a.target, "before": a.before, "after": a.after, "result": a.result, "detail": a.detail}
        for a in session.scalars(stmt)
    ]


@router.get("/api/events")
def list_events(
    _: User = Depends(require("events:read")),
    session: Session = Depends(get_session),
    type: str | None = Query(default=None, description="exact type or prefix, e.g. 'wan.'"),
    severity: str | None = None,
    since: datetime | None = None,
    limit: int = Query(default=200, le=2000),
) -> list[dict]:
    stmt = select(EventRow).order_by(EventRow.timestamp.desc()).limit(limit)
    if type:
        stmt = stmt.where(EventRow.type.startswith(type))
    if severity:
        stmt = stmt.where(EventRow.severity == severity)
    if since:
        stmt = stmt.where(EventRow.timestamp >= since)
    return [
        {"id": e.id, "type": e.type, "severity": e.severity, "source": e.source, "device": e.device, "ip": e.ip,
         "mac": e.mac, "user": e.user, "timestamp": e.timestamp, "description": e.description, "action": e.action,
         "status": e.status, "metadata": e.metadata_}
        for e in session.scalars(stmt)
    ]
