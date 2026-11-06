"""Audit trail (spec §42): who changed what, from where, before/after, and the result."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from fwpro.database.models import AuditLog


def record(
    session: Session,
    *,
    username: str,
    action: str,
    target: str,
    source_ip: str | None = None,
    before: dict[str, Any] | None = None,
    after: dict[str, Any] | None = None,
    result: str = "success",
    detail: str = "",
) -> AuditLog:
    entry = AuditLog(
        username=username,
        source_ip=source_ip,
        action=action,
        target=target,
        before=before,
        after=after,
        result=result,
        detail=detail[:4000],
    )
    session.add(entry)
    return entry
