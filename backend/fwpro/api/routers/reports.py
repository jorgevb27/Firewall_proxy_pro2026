"""Reports (spec §58, /api/reports): generate, list, export PDF/CSV/JSON, schedules."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from fwpro.api.deps import AppContext, client_ip, ctx, get_session, require
from fwpro.audit import service as audit
from fwpro.database.models import NotificationChannelRow, ReportRow, User
from fwpro.reports.builder import Sources
from fwpro.reports.export import EXPORTERS, to_csv
from fwpro.reports.models import ReportSpec, Schedule
from fwpro.reports.service import filename, generate, load_schedules, save_schedules, send_scheduled
from fwpro.reports.sources import Loki, Prometheus

router = APIRouter(prefix="/api/reports", tags=["reports"])
Read, Write = Depends(require("events:read")), Depends(require("notifications:write"))


def sources_for(c: AppContext) -> Sources:
    s = c.settings
    t = c.history_transport
    return Sources(
        prometheus=Prometheus(s.prometheus_url, s.history_timeout_s, t) if s.prometheus_url else None,
        loki=Loki(s.loki_url, s.history_timeout_s, t) if s.loki_url else None,
    )


def _summary(r: ReportRow) -> dict:
    return {"id": r.id, "name": r.name, "created_at": r.created_at, "created_by": r.created_by, "period_from": r.period_from,
            "period_to": r.period_to, "filter": r.data.get("filter", {}),
            "unavailable": [s["id"] for s in r.data.get("sections", []) if not s["available"]]}


@router.post("", status_code=201)
def create_report(spec: ReportSpec, request: Request, user: User = Read, session: Session = Depends(get_session),
                  c: AppContext = Depends(ctx)) -> dict:
    row = generate(session, spec, sources_for(c), user.username)
    audit.record(session, username=user.username, source_ip=client_ip(request), action="report.generate",
                 target=f"report:{row.id}", after={"name": spec.name, "period": spec.period.value, "filter": spec.filter.active()})
    session.commit()
    return {**row.data, "id": row.id}


@router.get("")
def list_reports(_: User = Read, session: Session = Depends(get_session), limit: int = Query(default=50, le=500)) -> list[dict]:
    return [_summary(r) for r in session.scalars(select(ReportRow).order_by(ReportRow.created_at.desc(), ReportRow.id.desc()).limit(limit))]


def _get(session: Session, report_id: int) -> ReportRow:
    row = session.get(ReportRow, report_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "report not found")
    return row


# Schedules are declared before /{report_id} so that "schedules" is not taken for an id.
@router.get("/schedules")
def get_schedules(_: User = Read, session: Session = Depends(get_session)) -> list[dict]:
    schedules, last = load_schedules(session)
    return [{**s.model_dump(mode="json"), "last_run": last.get(str(s.id))} for s in schedules]


@router.put("/schedules")
def put_schedules(body: list[Schedule], request: Request, user: User = Write, session: Session = Depends(get_session),
                  c: AppContext = Depends(ctx)) -> list[dict]:
    ids = [s.id for s in body]
    if len(ids) != len(set(ids)):
        raise HTTPException(422, "duplicate schedule id")
    channels = {r.id for r in session.scalars(select(NotificationChannelRow))}
    for s in body:
        if missing := set(s.channel_ids) - channels:
            raise HTTPException(422, f"schedule {s.id}: unknown channels {sorted(missing)}")
    old, last = load_schedules(session)
    old_by_id = {s.id: s for s in old}
    now = c.report_scheduler.clock()
    for s in body:
        prev = old_by_id.get(s.id)
        if prev is None or (prev.period, prev.hour, prev.timezone) != (s.period, s.hour, s.timezone):
            last[str(s.id)] = s.due_key(now)  # first run at the next occurrence, not immediately
    last = {k: v for k, v in last.items() if int(k) in ids}
    save_schedules(session, body, last)
    audit.record(session, username=user.username, source_ip=client_ip(request), action="report_schedules.update",
                 target="report_schedules", before={"schedules": [s.model_dump(mode="json") for s in old]},
                 after={"schedules": [s.model_dump(mode="json") for s in body]})
    session.commit()
    return get_schedules(user, session)


@router.post("/schedules/{schedule_id}/run")
def run_schedule(schedule_id: int, request: Request, user: User = Write, session: Session = Depends(get_session),
                 c: AppContext = Depends(ctx)) -> dict:
    """Generate and send a scheduled report now (for checking the channels and the content)."""
    schedules, _ = load_schedules(session)
    sch = next((s for s in schedules if s.id == schedule_id), None)
    if sch is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "schedule not found")
    row = generate(session, sch.spec(), sources_for(c), user.username)
    send_scheduled(c.notifier, sch, row)
    audit.record(session, username=user.username, source_ip=client_ip(request), action="report_schedule.run",
                 target=f"report_schedule:{schedule_id}", after={"report": row.id, "channels": sch.channel_ids})
    session.commit()
    return {"report_id": row.id, "queued_to": sch.channel_ids}


@router.get("/{report_id}")
def get_report(report_id: int, _: User = Read, session: Session = Depends(get_session)) -> dict:
    row = _get(session, report_id)
    return {**row.data, "id": row.id}


@router.get("/{report_id}/export")
def export_report(report_id: int, _: User = Read, session: Session = Depends(get_session),
                  format: str = Query(default="pdf", pattern="^(pdf|csv|json)$"),
                  section: str | None = Query(default=None, max_length=32)) -> Response:
    row = _get(session, report_id)
    data = {**row.data, "id": row.id}
    mime, fn = EXPORTERS[format]
    content = to_csv(data, section) if format == "csv" else fn(data)
    name = filename(row, format)
    return Response(content, media_type=mime, headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.delete("/{report_id}", status_code=204)
def delete_report(report_id: int, request: Request, user: User = Write, session: Session = Depends(get_session)) -> None:
    row = _get(session, report_id)
    audit.record(session, username=user.username, source_ip=client_ip(request), action="report.delete", target=f"report:{report_id}")
    session.delete(row)
    session.commit()
