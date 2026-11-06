"""Data retention (spec §46): keep PostgreSQL bounded. Deletes in batches so a large purge never
holds long locks on the events table."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from fwpro.database.models import AuditLog, EventRow, NotificationRow, ReportRow
from fwpro.security.policy import SecurityPolicy

BATCH = 5000


def _purge(session: Session, model, id_col, ts_col, cutoff: datetime) -> int:  # noqa: ANN001
    total = 0
    while True:
        ids = list(session.scalars(select(id_col).where(ts_col < cutoff).limit(BATCH)))
        if not ids:
            return total
        session.execute(delete(model).where(id_col.in_(ids)))
        session.commit()
        total += len(ids)


def purge(session: Session, policy: SecurityPolicy, now: datetime | None = None) -> dict[str, int]:
    now = now or datetime.now(timezone.utc)
    out: dict[str, int] = {}
    for name, days, model, id_col, ts_col in (
        ("events", policy.event_retention_days, EventRow, EventRow.id, EventRow.timestamp),
        ("notifications", policy.notification_retention_days, NotificationRow, NotificationRow.id, NotificationRow.created_at),
        ("reports", policy.report_retention_days, ReportRow, ReportRow.id, ReportRow.created_at),
        ("audit", policy.audit_retention_days, AuditLog, AuditLog.id, AuditLog.timestamp),
    ):
        out[name] = _purge(session, model, id_col, ts_col, now - timedelta(days=days)) if days > 0 else 0
    return out
