"""Report definitions (spec §58): period, filters and sections."""

from __future__ import annotations

from datetime import date, datetime, time, timedelta, timezone
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator

from fwpro.notifications.format import zone


class Period(StrEnum):
    DAILY = "daily"  # the previous full day
    WEEKLY = "weekly"  # the previous 7 full days
    MONTHLY = "monthly"  # the previous calendar month
    CUSTOM = "custom"


class Section(StrEnum):
    SUMMARY = "summary"
    THREATS = "threats"
    MALWARE = "malware"
    DEVICES = "devices"
    USERS = "users"
    VLANS = "vlans"
    WANS = "wans"
    APPLICATIONS = "applications"
    DOMAINS = "domains"
    CATEGORIES = "categories"


class ReportFilter(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ip: str | None = Field(default=None, pattern=r"^\d{1,3}(\.\d{1,3}){3}$")
    mac: str | None = Field(default=None, pattern=r"^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")
    user: str | None = Field(default=None, max_length=64)
    vlan_id: int | None = Field(default=None, ge=1, le=4094)
    wan: str | None = Field(default=None, max_length=32)
    application: str | None = Field(default=None, max_length=32)
    domain: str | None = Field(default=None, max_length=253, pattern=r"^[A-Za-z0-9.-]+$")
    category: str | None = Field(default=None, max_length=32)
    threat: str | None = Field(default=None, max_length=120)  # signature text, sid, malware name

    def active(self) -> dict:
        return {k: v for k, v in self.model_dump().items() if v not in (None, "")}


class ReportSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(default="Reporte", min_length=1, max_length=128)
    period: Period = Period.DAILY
    date_from: datetime | None = None
    date_to: datetime | None = None
    timezone: str = Field(default="UTC", max_length=64)
    filter: ReportFilter = Field(default_factory=ReportFilter)
    sections: list[Section] = Field(default_factory=lambda: list(Section))

    @model_validator(mode="after")
    def _check(self) -> ReportSpec:
        zone(self.timezone)
        if self.period == Period.CUSTOM:
            if self.date_from is None or self.date_to is None:
                raise ValueError("a custom report needs date_from and date_to")
            if self.date_to <= self.date_from:
                raise ValueError("date_to must be after date_from")
            if self.date_to - self.date_from > timedelta(days=366):
                raise ValueError("a report covers at most 366 days")
        self.sections = list(dict.fromkeys(self.sections)) or list(Section)
        return self

    def window(self, now: datetime) -> tuple[datetime, datetime]:
        """[start, end) in UTC. Daily/weekly/monthly are aligned to midnight in the report's zone."""
        tz = zone(self.timezone)
        if self.period == Period.CUSTOM:
            f, t = self.date_from, self.date_to
            f = f if f.tzinfo else f.replace(tzinfo=tz)
            t = t if t.tzinfo else t.replace(tzinfo=tz)
            return f.astimezone(timezone.utc), t.astimezone(timezone.utc)
        today = now.astimezone(tz).date()
        midnight = lambda d: datetime.combine(d, time.min, tzinfo=tz)  # noqa: E731
        if self.period == Period.DAILY:
            start, end = midnight(today - timedelta(days=1)), midnight(today)
        elif self.period == Period.WEEKLY:
            start, end = midnight(today - timedelta(days=7)), midnight(today)
        else:
            first = today.replace(day=1)
            prev = (first - timedelta(days=1)).replace(day=1)
            start, end = midnight(prev), midnight(first)
        return start.astimezone(timezone.utc), end.astimezone(timezone.utc)


class Schedule(BaseModel):
    """A report generated automatically and sent to channels (email/Telegram attach the file)."""

    model_config = ConfigDict(extra="forbid")
    id: int = Field(ge=1)
    enabled: bool = True
    name: str = Field(min_length=1, max_length=128)
    period: Period
    hour: int = Field(default=7, ge=0, le=23)
    timezone: str = Field(default="UTC", max_length=64)
    format: str = Field(default="pdf", pattern="^(pdf|csv|json)$")
    channel_ids: list[int] = Field(default_factory=list, max_length=10)
    filter: ReportFilter = Field(default_factory=ReportFilter)

    @model_validator(mode="after")
    def _check(self) -> Schedule:
        zone(self.timezone)
        if self.period == Period.CUSTOM:
            raise ValueError("schedules are daily, weekly or monthly")
        return self

    def due_key(self, now: datetime) -> str:
        """Identifier of the latest scheduled run at or before `now` (daily at `hour`, weekly on
        Monday, monthly on the 1st). The scheduler sends when it differs from the last one sent,
        so a run missed while the API was down is sent when it comes back."""
        local = now.astimezone(zone(self.timezone))
        d: date = local.date()
        if local.hour < self.hour:
            d -= timedelta(days=1)
        if self.period == Period.DAILY:
            return d.isoformat()
        if self.period == Period.WEEKLY:
            monday = d - timedelta(days=d.weekday())
            return f"{monday.isocalendar().year}-W{monday.isocalendar().week:02d}"
        return d.strftime("%Y-%m")

    def spec(self) -> ReportSpec:
        return ReportSpec(name=self.name, period=self.period, timezone=self.timezone, filter=self.filter)
