"""Persistence of events into PostgreSQL and ingestion of the agent's local event log."""

from __future__ import annotations

import logging

from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from fwpro.core.events import Event
from fwpro.database import settings as settings_repo
from fwpro.database.models import ConfigVersion, EventRow

log = logging.getLogger(__name__)


def _meta_ip(meta: dict) -> str | None:
    ip = meta.get("ip")
    return ip if isinstance(ip, str) and len(ip) <= 45 else None


def _row(event: Event) -> EventRow:
    return EventRow(
        id=event.id,
        type=event.type,
        severity=event.severity.value,
        source=event.source,
        device=event.device,
        ip=event.ip or _meta_ip(event.metadata),  # agent events carry the device IP in metadata
        mac=event.mac,
        user=event.user,
        timestamp=event.timestamp,
        description=event.description,
        action=event.action,
        status=event.status,
        metadata_=event.metadata,
    )


def store_event(session: Session, event: Event) -> EventRow:
    if (existing := session.get(EventRow, event.id)) is not None:
        return existing  # idempotent: the agent log may be read more than once
    row = _row(event)
    session.add(row)
    return row


def db_subscriber(factory: sessionmaker[Session]):
    """Event bus subscriber that writes every event in its own transaction."""

    def _store(event: Event) -> None:
        with factory() as session:
            store_event(session, event)
            session.commit()

    return _store


def sync_agent_events(session: Session, agent, on_event=None) -> int:  # noqa: ANN001 - AgentClient
    """Pull new events from the agent's JSONL log. Returns how many were stored. `on_event` is
    called for each new event after the commit (used to push them to live clients)."""
    cursor = (settings_repo.get_raw(session, settings_repo.AGENT_EVENT_CURSOR) or {}).get("seq", 0)
    records = agent.events(after=cursor)
    parsed: list[Event] = []
    for rec in records:
        try:
            parsed.append(Event.model_validate(rec["event"]))
        except (KeyError, ValueError):
            log.warning("skipping malformed agent event seq=%s", rec.get("seq"))
        cursor = max(cursor, rec.get("seq", cursor))
    # Idempotent (the log may be read twice after a crash) with one query per 1000 events instead
    # of one per event: ingestion went from ~400 to several thousand events/s (phase 8 load test).
    ids = list(dict.fromkeys(e.id for e in parsed))
    existing: set[str] = set()
    for i in range(0, len(ids), 1000):
        existing.update(session.scalars(select(EventRow.id).where(EventRow.id.in_(ids[i:i + 1000]))))
    stored: list[Event] = []
    for event in parsed:
        if event.id not in existing:
            existing.add(event.id)
            stored.append(event)
    session.add_all([_row(e) for e in stored])
    for event in stored:
        # The API saw that apply succeed; only the agent knows it was not confirmed in time.
        if event.type == "config.auto_reverted" and event.metadata.get("ok"):
            session.execute(update(ConfigVersion)
                            .where(ConfigVersion.version == event.metadata.get("version"), ConfigVersion.status == "applied")
                            .values(status="rolled_back"))
    if records:
        settings_repo.put_raw(session, settings_repo.AGENT_EVENT_CURSOR, {"seq": cursor})
    session.commit()
    if on_event:
        for event in stored:
            on_event(event)
    return len(records)  # consumed from the log (duplicates included), so the caller keeps reading
