"""Typed access to the `settings` table: operator-tunable configuration kept in the database."""

from __future__ import annotations

from typing import TypeVar

from pydantic import BaseModel
from sqlalchemy.orm import Session

from fwpro.database.models import Setting

M = TypeVar("M", bound=BaseModel)

FIREWALL = "firewall"
MULTIWAN = "multiwan"
PROXY = "proxy"
DNS = "dns"
DHCP = "dhcp"
MONITORING = "monitoring"
SECURITY = "security"
ANTIVIRUS = "antivirus"
RANSOMWARE = "ransomware"
SANDBOX = "sandbox"
DOMAIN_FEEDS = "domain_feeds"  # list name -> source URL and result of the last update
AGENT_EVENT_CURSOR = "agent_event_cursor"
NOTIFICATIONS = "notifications"  # AntiSpamPolicy
REPORT_SCHEDULES = "report_schedules"
SECURITY_POLICY = "security_policy"  # MFA policy and data retention (phase 8)


def get_raw(session: Session, key: str) -> dict | None:
    row = session.get(Setting, key)
    return row.value if row else None


def put_raw(session: Session, key: str, value: dict) -> None:
    row = session.get(Setting, key)
    if row is None:
        session.add(Setting(key=key, value=value))
    else:
        row.value = value


def get_model(session: Session, key: str, model: type[M]) -> M | None:
    raw = get_raw(session, key)
    return model.model_validate(raw) if raw is not None else None


def put_model(session: Session, key: str, value: BaseModel) -> None:
    put_raw(session, key, value.model_dump(mode="json"))
