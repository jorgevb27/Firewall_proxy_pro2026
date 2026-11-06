"""Notification channels, anti-spam policy and delivery history (spec §39-§40, /api/notifications)."""

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from fwpro.api.deps import AppContext, client_ip, ctx, get_session, require
from fwpro.audit import service as audit
from fwpro.database import settings as settings_repo
from fwpro.database.models import NotificationChannelRow, NotificationRow, User
from fwpro.notifications.format import CATEGORY_LABEL
from fwpro.notifications.models import SECRET_REQUIRED, AntiSpamPolicy, Category, ChannelConfig

router = APIRouter(prefix="/api/notifications", tags=["notifications"])
Read, Write = Depends(require("events:read")), Depends(require("notifications:write"))


class ChannelIn(ChannelConfig):
    # write-only credential: omitted on update = keep the stored one, "" = remove it
    secret: str | None = Field(default=None, max_length=4096)


def _out(row: NotificationChannelRow) -> dict:
    return {"id": row.id, **row.config, "has_secret": bool(row.secret_enc)}


def _audit_cfg(cfg: dict) -> dict:
    return {k: v for k, v in cfg.items() if k != "secret"}


@router.get("/categories")
def categories(_: User = Read) -> list[dict]:
    return [{"id": c.value, "label": CATEGORY_LABEL[c]} for c in Category]


@router.get("/channels")
def list_channels(_: User = Read, session: Session = Depends(get_session)) -> list[dict]:
    return [_out(r) for r in session.scalars(select(NotificationChannelRow).order_by(NotificationChannelRow.id))]


def _secret_check(body: ChannelIn, existing: str | None) -> None:
    has = bool(body.secret) if body.secret is not None else bool(existing)
    if SECRET_REQUIRED[body.kind] and not has:
        raise HTTPException(422, f"{body.kind.value} needs its access token in 'secret'")


@router.post("/channels", status_code=201)
def create_channel(body: ChannelIn, request: Request, user: User = Write, session: Session = Depends(get_session),
                   c: AppContext = Depends(ctx)) -> dict:
    _secret_check(body, None)
    cfg = body.model_dump(mode="json", exclude={"secret"})
    row = NotificationChannelRow(config=cfg, secret_enc=c.notifier.box.encrypt(body.secret) if body.secret else None)
    session.add(row)
    session.flush()
    audit.record(session, username=user.username, source_ip=client_ip(request), action="notification_channel.create",
                 target=f"notification_channel:{row.id}", after=_audit_cfg(cfg))
    session.commit()
    c.notifier.reload()
    return _out(row)


@router.put("/channels/{channel_id}")
def update_channel(channel_id: int, body: ChannelIn, request: Request, user: User = Write,
                   session: Session = Depends(get_session), c: AppContext = Depends(ctx)) -> dict:
    row = session.get(NotificationChannelRow, channel_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "channel not found")
    _secret_check(body, row.secret_enc)
    before = dict(row.config)
    row.config = body.model_dump(mode="json", exclude={"secret"})
    if body.secret is not None:
        row.secret_enc = c.notifier.box.encrypt(body.secret) if body.secret else None
    audit.record(session, username=user.username, source_ip=client_ip(request), action="notification_channel.update",
                 target=f"notification_channel:{channel_id}", before=before,
                 after={**row.config, "secret_changed": body.secret is not None})
    session.commit()
    c.notifier.reload()
    return _out(row)


@router.delete("/channels/{channel_id}", status_code=204)
def delete_channel(channel_id: int, request: Request, user: User = Write, session: Session = Depends(get_session),
                   c: AppContext = Depends(ctx)) -> None:
    row = session.get(NotificationChannelRow, channel_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "channel not found")
    audit.record(session, username=user.username, source_ip=client_ip(request), action="notification_channel.delete",
                 target=f"notification_channel:{channel_id}", before=row.config)
    session.delete(row)
    session.commit()
    c.notifier.reload()


@router.post("/channels/{channel_id}/test")
def test_channel(channel_id: int, request: Request, user: User = Write, session: Session = Depends(get_session),
                 c: AppContext = Depends(ctx)) -> dict:
    if session.get(NotificationChannelRow, channel_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "channel not found")
    result = c.notifier.send_test(channel_id)
    audit.record(session, username=user.username, source_ip=client_ip(request), action="notification_channel.test",
                 target=f"notification_channel:{channel_id}", result="success" if result["ok"] else "failure",
                 detail=result.get("error") or "")
    session.commit()
    return result


@router.get("/policy")
def get_policy(_: User = Read, session: Session = Depends(get_session)) -> dict:
    p = settings_repo.get_model(session, settings_repo.NOTIFICATIONS, AntiSpamPolicy) or AntiSpamPolicy()
    return p.model_dump()


@router.put("/policy")
def put_policy(body: AntiSpamPolicy, request: Request, user: User = Write, session: Session = Depends(get_session),
               c: AppContext = Depends(ctx)) -> dict:
    before = settings_repo.get_raw(session, settings_repo.NOTIFICATIONS)
    settings_repo.put_model(session, settings_repo.NOTIFICATIONS, body)
    audit.record(session, username=user.username, source_ip=client_ip(request), action="notification_policy.update",
                 target="notifications", before=before, after=body.model_dump())
    session.commit()
    c.notifier.reload()
    return body.model_dump()


@router.get("")
def history(_: User = Read, session: Session = Depends(get_session), limit: int = Query(default=200, le=2000),
            channel_id: int | None = None, status_: str | None = Query(default=None, alias="status", pattern="^(sent|failed)$")) -> list[dict]:
    stmt = select(NotificationRow).order_by(NotificationRow.created_at.desc()).limit(limit)
    if channel_id is not None:
        stmt = stmt.where(NotificationRow.channel_id == channel_id)
    if status_:
        stmt = stmt.where(NotificationRow.status == status_)
    return [{"id": n.id, "created_at": n.created_at, "channel_id": n.channel_id, "channel": n.channel_name, "kind": n.kind,
             "category": n.category, "severity": n.severity, "title": n.title, "body": n.body, "count": len(n.event_ids or []),
             "status": n.status, "attempts": n.attempts, "error": n.error} for n in session.scalars(stmt)]


class _Status(BaseModel):
    queue: int
    dropped: int
    channels: dict


@router.get("/status", response_model=_Status)
def notifier_status(_: User = Read, c: AppContext = Depends(ctx)) -> dict:
    return c.notifier.status()
