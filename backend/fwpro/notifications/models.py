"""Notification channels and anti-spam policy (spec §39-§40).

Credentials (bot token, WhatsApp access token, SMTP password, webhook HMAC secret) are not part of
these models: they are stored encrypted beside the channel and never returned by the API.
"""

from __future__ import annotations

import re
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from fwpro.core.events import Severity


class ChannelKind(StrEnum):
    TELEGRAM = "telegram"
    WHATSAPP = "whatsapp"
    EMAIL = "email"
    WEBHOOK = "webhook"


class Category(StrEnum):
    """What the operator subscribes to (spec §39 'Eventos'). Event types map to these in classify.py."""

    MALWARE = "malware"
    RANSOMWARE = "ransomware"
    SUSPICIOUS_FILE = "suspicious_file"
    ISOLATED = "isolated"
    IDS = "ids"
    IPS = "ips"
    WAN_DOWN = "wan_down"
    FAILOVER = "failover"
    UNKNOWN_DEVICE = "unknown_device"
    PORT_SCAN = "port_scan"
    VPN = "vpn"
    SYSTEM = "system"


SEVERITY_RANK = {Severity.INFO: 0, Severity.WARNING: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}

_EMAIL = re.compile(r"^[^@\s]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,}$")
_HOST = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TelegramParams(_Strict):
    chat_id: str = Field(pattern=r"^(-?\d{1,20}|@[A-Za-z0-9_]{5,32})$")


class WhatsAppParams(_Strict):
    """WhatsApp Business Cloud API (Meta). Free text is only delivered inside the 24 h customer
    service window; outside it Meta requires an approved template, so `template` should be set
    for alerting (body with two parameters: title and detail)."""

    phone_number_id: str = Field(pattern=r"^\d{5,20}$")
    to: list[str] = Field(min_length=1, max_length=10)
    template: str = Field(default="", pattern=r"^[a-z0-9_]{0,512}$")
    language: str = Field(default="es", pattern=r"^[a-z]{2,3}(_[A-Z]{2})?$")
    api_version: str = Field(default="v21.0", pattern=r"^v\d{1,2}\.\d$")

    @field_validator("to")
    @classmethod
    def _e164(cls, v: list[str]) -> list[str]:
        out = []
        for n in v:
            n = n.replace(" ", "").lstrip("+")
            if not re.fullmatch(r"\d{8,15}", n):
                raise ValueError(f"{n!r} is not an international number (E.164, digits only)")
            out.append(n)
        return out


class EmailParams(_Strict):
    host: str = Field(max_length=253)
    port: int = Field(default=587, ge=1, le=65535)
    security: str = Field(default="starttls", pattern="^(starttls|ssl|none)$")
    username: str = Field(default="", max_length=254)
    from_addr: str
    to: list[str] = Field(min_length=1, max_length=20)

    @field_validator("host")
    @classmethod
    def _host(cls, v: str) -> str:
        if not _HOST.match(v):
            raise ValueError("invalid SMTP host")
        return v

    @field_validator("from_addr")
    @classmethod
    def _from(cls, v: str) -> str:
        if not _EMAIL.match(v):
            raise ValueError("invalid sender address")
        return v

    @field_validator("to")
    @classmethod
    def _to(cls, v: list[str]) -> list[str]:
        for a in v:
            if not _EMAIL.match(a):
                raise ValueError(f"invalid address {a!r}")
        return v


class WebhookParams(_Strict):
    url: str = Field(max_length=2000, pattern=r"^https?://[^\s/$.?#].[^\s]*$")


PARAMS: dict[ChannelKind, type[BaseModel]] = {
    ChannelKind.TELEGRAM: TelegramParams,
    ChannelKind.WHATSAPP: WhatsAppParams,
    ChannelKind.EMAIL: EmailParams,
    ChannelKind.WEBHOOK: WebhookParams,
}

# What each kind needs as credential (None = none required).
SECRET_REQUIRED = {ChannelKind.TELEGRAM: True, ChannelKind.WHATSAPP: True, ChannelKind.EMAIL: False, ChannelKind.WEBHOOK: False}


class ChannelConfig(_Strict):
    name: str = Field(min_length=1, max_length=64)
    kind: ChannelKind
    enabled: bool = True
    min_severity: Severity = Severity.HIGH
    categories: list[Category] = Field(default_factory=lambda: list(Category))
    params: dict

    @model_validator(mode="after")
    def _params(self) -> ChannelConfig:
        self.params = PARAMS[self.kind].model_validate(self.params).model_dump()
        self.categories = list(dict.fromkeys(self.categories))
        return self

    def wants(self, category: Category, severity: Severity) -> bool:
        return self.enabled and category in self.categories and SEVERITY_RANK[severity] >= SEVERITY_RANK[self.min_severity]


class AntiSpamPolicy(_Strict):
    """Spec §40. Per channel: the first event of a kind is sent at once; repeats of the same kind
    (same event type and device) within the cooldown are counted and sent as one summary when it
    ends. A higher severity during the cooldown is sent at once (escalation). Above the hourly
    rate limit, messages go to a digest sent every `digest_minutes`."""

    cooldown_minutes: int = Field(default=10, ge=0, le=1440)
    rate_limit_per_hour: int = Field(default=30, ge=1, le=3600)
    digest_minutes: int = Field(default=15, ge=1, le=1440)
    critical_bypasses_rate_limit: bool = True
    timezone: str = Field(default="UTC", max_length=64)

    @field_validator("timezone")
    @classmethod
    def _tz(cls, v: str) -> str:
        from fwpro.notifications.format import zone

        zone(v)  # raises for an unknown zone
        return v
