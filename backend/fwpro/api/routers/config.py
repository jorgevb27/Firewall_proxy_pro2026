"""Preview, apply, confirm, versions, diff and rollback of the gateway configuration."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from fwpro.agent.client import AgentClient, AgentUnavailable
from fwpro.api.deps import actor, get_agent, get_session, require
from fwpro.audit import service as audit
from fwpro.backup import versions
from fwpro.backup.builder import MissingSettings, build_desired_state
from fwpro.database.models import ConfigVersion, User
from fwpro.dhcp.dnsmasq import render_dhcp
from fwpro.dns.unbound import render_unbound
from fwpro.firewall.compiler import compile_nftables
from fwpro.proxy.squid import render_squid
from fwpro.routing.compiler import compile_routing
from fwpro.state.validation import collect_errors

router = APIRouter(prefix="/api/config", tags=["config"])


class ApplyRequest(BaseModel):
    comment: str = Field(default="", max_length=255)
    # Strongly recommended for remote changes: auto-revert unless confirmed in time.
    confirm_timeout_s: int | None = Field(default=None, ge=10, le=3600)


class VersionOut(BaseModel):
    version: int
    sha256: str
    author: str
    comment: str
    status: str
    created_at: object
    applied_at: object | None
    result: dict | None = None


def _out(v: ConfigVersion, with_result: bool = False) -> VersionOut:
    return VersionOut(version=v.version, sha256=v.sha256, author=v.author, comment=v.comment, status=v.status,
                      created_at=v.created_at, applied_at=v.applied_at, result=v.result if with_result else None)


def _build(session: Session):
    try:
        return build_desired_state(session, version=versions.next_version(session))
    except MissingSettings as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except ValidationError as exc:
        raise HTTPException(422, exc.errors(include_url=False, include_context=False)) from exc


@router.get("/preview")
def preview(_: User = Depends(require("config:read")), session: Session = Depends(get_session)) -> dict:
    """Candidate configuration compiled exactly as the agent would load it. Nothing is applied."""
    state = _build(session)
    errors = collect_errors(state)
    return {
        "version": state.version,
        "sha256": state.content_hash(),
        "valid": not errors,
        "errors": errors,
        "nftables": compile_nftables(state) if not errors else None,
        "routing": compile_routing(state).batch() if not errors else None,
        "services": {
            "proxy": render_squid(state).files if state.proxy.enabled and not errors else None,
            "dns": render_unbound(state) if state.dns.enabled and not errors else None,
            "dhcp": render_dhcp(state) if state.dhcp.enabled and not errors else None,
        },
        "state": state.model_dump(mode="json"),
    }


@router.get("/status")
def config_status(_: User = Depends(require("config:read")), session: Session = Depends(get_session)) -> dict:
    """Whether the candidate configuration in the database differs from the last applied one."""
    applied = session.scalar(select(ConfigVersion).where(ConfigVersion.status == "applied")
                             .order_by(ConfigVersion.version.desc()).limit(1))
    try:
        candidate = build_desired_state(session).content_hash()
        error = None
    except (MissingSettings, ValidationError) as exc:
        candidate, error = None, str(exc)[:500]
    return {
        "applied_version": applied.version if applied else None,
        "applied_sha256": applied.sha256 if applied else None,
        "candidate_sha256": candidate,
        "pending": candidate is not None and (applied is None or applied.sha256 != candidate),
        "error": error,
    }


@router.post("/apply", response_model=VersionOut)
def apply(body: ApplyRequest, request: Request, user: User = Depends(require("config:apply")),
          session: Session = Depends(get_session), agent: AgentClient = Depends(get_agent)):
    try:
        version = versions.apply_current(session, agent, actor(request, user), comment=body.comment,
                                         confirm_timeout_s=body.confirm_timeout_s)
    except MissingSettings as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except versions.ApplyRejected as exc:
        raise HTTPException(422, {"errors": exc.errors}) from exc
    return _out(version, with_result=True)


@router.post("/confirm")
def confirm(request: Request, user: User = Depends(require("config:apply")), session: Session = Depends(get_session),
            agent: AgentClient = Depends(get_agent)) -> dict:
    try:
        result = agent.confirm()
    except AgentUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    a = actor(request, user)
    audit.record(session, username=a.username, source_ip=a.source_ip, action="config.confirm",
                 target=f"version:{result.get('confirmed')}")
    session.commit()
    return result


@router.get("/versions", response_model=list[VersionOut])
def list_versions(_: User = Depends(require("config:read")), session: Session = Depends(get_session),
                  limit: int = Query(default=50, le=500)):
    return [_out(v) for v in session.scalars(select(ConfigVersion).order_by(ConfigVersion.version.desc()).limit(limit))]


def _version_or_404(session: Session, version: int) -> ConfigVersion:
    row = versions.get_version(session, version)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"version {version} not found")
    return row


@router.get("/versions/{version}")
def get_version(version: int, _: User = Depends(require("config:read")), session: Session = Depends(get_session)) -> dict:
    row = _version_or_404(session, version)
    return {**_out(row, with_result=True).model_dump(), "state": row.state}


@router.get("/versions/{a}/diff/{b}", response_class=PlainTextResponse)
def diff(a: int, b: int, _: User = Depends(require("config:read")), session: Session = Depends(get_session)) -> str:
    return versions.diff_versions(_version_or_404(session, a), _version_or_404(session, b))


@router.post("/versions/{version}/rollback", response_model=VersionOut)
def rollback(version: int, request: Request, body: ApplyRequest | None = None, user: User = Depends(require("config:apply")),
             session: Session = Depends(get_session), agent: AgentClient = Depends(get_agent)):
    _version_or_404(session, version)
    try:
        row = versions.rollback_to(session, agent, actor(request, user), version,
                                   confirm_timeout_s=body.confirm_timeout_s if body else None)
    except versions.ApplyRejected as exc:
        raise HTTPException(422, {"errors": exc.errors}) from exc
    return _out(row, with_result=True)
