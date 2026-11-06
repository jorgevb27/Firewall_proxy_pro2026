"""ORM models.

Network configuration objects (interfaces, LANs, WANs, routes, NAT, filter rules) are stored as
a validated `spec` JSON document per row: they are always read and written whole, and the
Pydantic models in fwpro.state are the single source of truth for their schema and validation.
Data that is queried, filtered or grows with the network (devices, events, audit, users) has
proper columns and indexes.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    type_annotation_map = {dict[str, Any]: JSON, list[Any]: JSON}


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


# ---------------------------------------------------------------------------- identity


class User(TimestampMixin, Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    full_name: Mapped[str] = mapped_column(String(128), default="")
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(32))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_login: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    token_version: Mapped[int] = mapped_column(Integer, default=0)  # bump to revoke all sessions
    # MFA (spec §56): TOTP secret encrypted with SecretBox; pending until the first code is verified
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    mfa_secret_enc: Mapped[str | None] = mapped_column(Text)
    mfa_last_step: Mapped[int | None] = mapped_column(Integer)  # last accepted TOTP step (anti-replay)
    mfa_recovery: Mapped[list[Any]] = mapped_column(JSON, default=list)  # sha256 of unused recovery codes


# ---------------------------------------------------------------------------- network configuration


class _ConfigItem(TimestampMixin):
    id: Mapped[int] = mapped_column(primary_key=True)
    spec: Mapped[dict[str, Any]] = mapped_column(JSON)


class InterfaceRow(_ConfigItem, Base):
    __tablename__ = "interfaces"


class LanRow(_ConfigItem, Base):
    __tablename__ = "lans"


class WanRow(_ConfigItem, Base):
    __tablename__ = "wans"


class StaticRouteRow(_ConfigItem, Base):
    __tablename__ = "routes"


class PbrRuleRow(_ConfigItem, Base):
    __tablename__ = "pbr_rules"


class NatRuleRow(_ConfigItem, Base):
    __tablename__ = "nat_rules"


class FirewallRuleRow(_ConfigItem, Base):
    __tablename__ = "firewall_rules"


class VlanRow(_ConfigItem, Base):
    __tablename__ = "vlans"


class AddressGroupRow(_ConfigItem, Base):
    __tablename__ = "address_groups"


class ScheduleRow(_ConfigItem, Base):
    __tablename__ = "schedules"


class DomainListRow(_ConfigItem, Base):
    """Navigation categories and black/white lists (spec §15 'Categorías')."""

    __tablename__ = "domain_lists"


class ApplicationRow(_ConfigItem, Base):
    __tablename__ = "applications"


class ProxyRuleRow(_ConfigItem, Base):
    __tablename__ = "proxy_rules"


class IocRow(_ConfigItem, Base):
    """Indicators of compromise (spec §45 ioc_indicators, §63)."""

    __tablename__ = "ioc_indicators"


class Setting(TimestampMixin, Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict[str, Any]] = mapped_column(JSON)


# ---------------------------------------------------------------------------- inventory


class Device(TimestampMixin, Base):
    __tablename__ = "devices"
    id: Mapped[int] = mapped_column(primary_key=True)
    mac: Mapped[str] = mapped_column(String(17), unique=True)
    ip: Mapped[str | None] = mapped_column(String(15), index=True)  # authorized / reserved IP
    last_ip: Mapped[str | None] = mapped_column(String(15))  # last observed IP
    hostname: Mapped[str] = mapped_column(String(64), default="")
    vendor: Mapped[str] = mapped_column(String(64), default="")
    user_name: Mapped[str] = mapped_column(String(64), default="")
    vlan_id: Mapped[int | None] = mapped_column(Integer)
    interface: Mapped[str | None] = mapped_column(String(16))
    switch: Mapped[str] = mapped_column(String(64), default="")
    switch_port: Mapped[str] = mapped_column(String(32), default="")
    status: Mapped[str] = mapped_column(String(16), default="unknown", index=True)
    down_kbps: Mapped[int | None] = mapped_column(Integer)  # bandwidth limit, None = unlimited
    up_kbps: Mapped[int | None] = mapped_column(Integer)
    notes: Mapped[str] = mapped_column(Text, default="")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DeviceObservation(Base):
    __tablename__ = "device_observations"
    id: Mapped[int] = mapped_column(primary_key=True)
    device_id: Mapped[int] = mapped_column(ForeignKey("devices.id", ondelete="CASCADE"), index=True)
    kind: Mapped[str] = mapped_column(String(32))  # ip_changed | ip_conflict | first_seen ...
    ip: Mapped[str | None] = mapped_column(String(15))
    mac: Mapped[str | None] = mapped_column(String(17))
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


# ---------------------------------------------------------------------------- events, audit, versions


class EventRow(Base):
    __tablename__ = "events"
    # reports and the Security Center filter by type or device within a time range (phase 8)
    __table_args__ = (Index("ix_events_type_timestamp", "type", "timestamp"), Index("ix_events_ip_timestamp", "ip", "timestamp"))
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    type: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[str] = mapped_column(String(16), index=True)
    source: Mapped[str] = mapped_column(String(32))
    device: Mapped[str | None] = mapped_column(String(64))
    ip: Mapped[str | None] = mapped_column(String(45))
    mac: Mapped[str | None] = mapped_column(String(17))
    user: Mapped[str | None] = mapped_column(String(64))
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    description: Mapped[str] = mapped_column(Text)
    action: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(16), default="new")
    metadata_: Mapped[dict[str, Any]] = mapped_column("metadata", JSON, default=dict)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    username: Mapped[str] = mapped_column(String(64), index=True)
    source_ip: Mapped[str | None] = mapped_column(String(45))
    action: Mapped[str] = mapped_column(String(64), index=True)
    target: Mapped[str] = mapped_column(String(128))
    before: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    after: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    result: Mapped[str] = mapped_column(String(16))  # success | failure | denied
    detail: Mapped[str] = mapped_column(Text, default="")


class NotificationChannelRow(TimestampMixin, Base):
    """Spec §45 notification_channels. `config` is a validated ChannelConfig; the credential is
    encrypted (fwpro.core.secretbox) and never leaves the API."""

    __tablename__ = "notification_channels"
    id: Mapped[int] = mapped_column(primary_key=True)
    config: Mapped[dict[str, Any]] = mapped_column(JSON)
    secret_enc: Mapped[str | None] = mapped_column(Text)


class NotificationRow(Base):
    """Spec §45 notifications: every message attempted, with its outcome."""

    __tablename__ = "notifications"
    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    channel_id: Mapped[int | None] = mapped_column(ForeignKey("notification_channels.id", ondelete="SET NULL"), index=True)
    channel_name: Mapped[str] = mapped_column(String(64))
    kind: Mapped[str] = mapped_column(String(16))  # event | summary | digest | test | report
    category: Mapped[str] = mapped_column(String(32))
    severity: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(200))
    body: Mapped[str] = mapped_column(Text)
    event_ids: Mapped[list[Any]] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(16), index=True)  # sent | failed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str] = mapped_column(Text, default="")


class ReportRow(Base):
    """Spec §58: generated reports. `data` holds the computed tables, so every export (PDF, CSV,
    JSON) of a report shows the same figures."""

    __tablename__ = "reports"
    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    name: Mapped[str] = mapped_column(String(128))
    period_from: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    period_to: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    spec: Mapped[dict[str, Any]] = mapped_column(JSON)
    data: Mapped[dict[str, Any]] = mapped_column(JSON)
    created_by: Mapped[str] = mapped_column(String(64))


class ConfigVersion(Base):
    __tablename__ = "config_versions"
    __table_args__ = (UniqueConstraint("version"), Index("ix_config_versions_status", "status"))
    id: Mapped[int] = mapped_column(primary_key=True)
    version: Mapped[int] = mapped_column(Integer)
    sha256: Mapped[str] = mapped_column(String(64))
    state: Mapped[dict[str, Any]] = mapped_column(JSON)
    author: Mapped[str] = mapped_column(String(64))
    comment: Mapped[str] = mapped_column(String(255), default="")
    status: Mapped[str] = mapped_column(String(16))  # pending | applied | failed | rolled_back
    result: Mapped[dict[str, Any] | None] = mapped_column(JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    applied_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
