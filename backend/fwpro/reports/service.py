"""Report generation, storage and scheduled delivery."""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import datetime, timezone

from sqlalchemy.orm import Session, sessionmaker

from fwpro.core.events import Severity
from fwpro.database import settings as settings_repo
from fwpro.database.models import ReportRow
from fwpro.notifications.channels import Attachment
from fwpro.notifications.format import Message
from fwpro.reports.builder import Sources, build_report
from fwpro.reports.export import EXPORTERS
from fwpro.reports.models import ReportSpec, Schedule

log = logging.getLogger(__name__)


def generate(session: Session, spec: ReportSpec, sources: Sources, created_by: str, now: datetime | None = None) -> ReportRow:
    data = build_report(session, spec, sources, now)
    row = ReportRow(name=spec.name, period_from=datetime.fromisoformat(data["period"]["from"]),
                    period_to=datetime.fromisoformat(data["period"]["to"]), spec=spec.model_dump(mode="json"), data=data,
                    created_by=created_by)
    session.add(row)
    session.flush()
    data["id"] = row.id
    return row


def filename(row: ReportRow, fmt: str) -> str:
    return f"reporte-{row.id}-{row.period_from:%Y%m%d}-{row.period_to:%Y%m%d}.{fmt}"


def load_schedules(session: Session) -> tuple[list[Schedule], dict[str, str]]:
    raw = settings_repo.get_raw(session, settings_repo.REPORT_SCHEDULES) or {}
    schedules = []
    for s in raw.get("schedules", []):
        try:
            schedules.append(Schedule.model_validate(s))
        except ValueError:
            log.error("invalid report schedule skipped: %s", s)
    return schedules, dict(raw.get("last", {}))


def save_schedules(session: Session, schedules: list[Schedule], last: dict[str, str]) -> None:
    settings_repo.put_raw(session, settings_repo.REPORT_SCHEDULES,
                          {"schedules": [s.model_dump(mode="json") for s in schedules], "last": last})


def summary_text(data: dict) -> str:
    summary = next((s for s in data["sections"] if s["id"] == "summary" and s["available"]), None)
    lines = [f"Periodo: {data['period']['from'][:16].replace('T', ' ')} — {data['period']['to'][:16].replace('T', ' ')} UTC"]
    if summary:
        lines += [f"{r['metric']}: {r['value']}" for r in summary["rows"] if r["value"]][:12]
    return "\n".join(lines)


def send_scheduled(notifier, sch: Schedule, row: ReportRow) -> None:  # noqa: ANN001 - Notifier
    mime, fn = EXPORTERS[sch.format]
    att = Attachment(filename(row, sch.format), fn(row.data), mime.split(";")[0])
    msg = Message(f"📊 {sch.name}", summary_text(row.data), Severity.INFO, "report", kind="report")
    notifier.reload()
    notifier.enqueue_report(sch.channel_ids, msg, att)


class ReportScheduler:
    def __init__(self, session_factory: sessionmaker[Session], notifier, sources: Callable[[], Sources],  # noqa: ANN001
                 clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> None:
        self.session_factory = session_factory
        self.notifier = notifier
        self.sources = sources
        self.clock = clock

    def tick(self) -> list[int]:
        now = self.clock()
        done: list[int] = []
        with self.session_factory() as s:
            schedules, last = load_schedules(s)
            for sch in schedules:
                key = sch.due_key(now)
                if not sch.enabled or last.get(str(sch.id)) == key:
                    continue
                try:
                    row = generate(s, sch.spec(), self.sources(), f"schedule:{sch.id}", now)
                    send_scheduled(self.notifier, sch, row)
                    done.append(row.id)
                except Exception:  # noqa: BLE001 - one broken schedule must not stop the others
                    log.exception("scheduled report %s failed", sch.id)
                last[str(sch.id)] = key  # not retried every tick on failure; the next period runs normally
                save_schedules(s, schedules, last)
                s.commit()
        return done
