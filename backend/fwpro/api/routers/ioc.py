"""Indicators of compromise (spec §63), sandbox jobs (spec §27) and response automation (spec §62)."""

import ipaddress
import re
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from fwpro.agent.client import AgentClient, AgentUnavailable
from fwpro.api.deps import client_ip, get_agent, get_session, require
from fwpro.audit import service as audit
from fwpro.database import settings as settings_repo
from fwpro.database.models import IocRow, User
from fwpro.state.models import Ioc, IocAction, IocType, ResponseAction, ResponsePolicy, SecuritySettings, Severity4

router = APIRouter(tags=["ioc"])
Read, Write, Respond = Depends(require("security:read")), Depends(require("security:write")), Depends(require("security:respond"))


def _agent(fn):
    try:
        return fn()
    except AgentUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc


def detect_type(value: str) -> IocType | None:
    """Best-effort type detection for feed imports (one indicator per line)."""
    v = value.strip()
    if re.fullmatch(r"[0-9a-fA-F]{64}", v):
        return IocType.SHA256
    if re.fullmatch(r"[0-9a-fA-F]{40}", v):
        return IocType.SHA1
    if re.fullmatch(r"[0-9a-fA-F]{32}", v):
        return IocType.MD5
    if re.fullmatch(r"([0-9a-fA-F]{2}:){19}[0-9a-fA-F]{2}", v):
        return IocType.CERTIFICATE
    if re.match(r"^https?://", v, re.I):
        return IocType.URL
    try:
        ipaddress.IPv4Network(v, strict=False)
        return IocType.IP
    except ValueError:
        pass
    if re.fullmatch(r"[A-Za-z0-9.\-*]+\.[A-Za-z]{2,}", v):
        return IocType.DOMAIN
    return None


def _next_id(session: Session) -> int:
    return (session.scalar(select(func.max(IocRow.id))) or 0) + 1


def _existing(session: Session) -> set[tuple[str, str]]:
    return {(r.spec["type"], r.spec["value"]) for r in session.scalars(select(IocRow))}


class ImportRequest(BaseModel):
    text: str = Field(max_length=10_000_000)
    action: IocAction = IocAction.BLOCK
    severity: Severity4 = Severity4.HIGH
    source: str = Field(default="feed", max_length=64)
    expires_days: int | None = Field(default=None, ge=1, le=3650)
    description: str = Field(default="", max_length=200)


@router.post("/api/iocs/import")
def import_iocs(request: Request, body: ImportRequest = Body(...), user: User = Write,
                session: Session = Depends(get_session)) -> dict:
    """Import a feed: one indicator per line (IP/CIDR, domain, URL, SHA-256/SHA-1/MD5, certificate
    fingerprint); '#' comments and CSV lines (first column) are accepted. Duplicates are skipped."""
    existing = _existing(session)
    next_id = _next_id(session)
    expires = datetime.now(timezone.utc) + timedelta(days=body.expires_days) if body.expires_days else None
    added = skipped = rejected = 0
    for raw in body.text.splitlines():
        line = raw.split("#", 1)[0].strip().split(",")[0].strip().strip('"')
        if not line:
            continue
        t = detect_type(line)
        if t is None:
            rejected += 1
            continue
        try:
            ioc = Ioc(id=next_id, type=t, value=line, action=body.action, severity=body.severity, source=body.source,
                      description=body.description, expires_at=expires)
        except ValidationError:
            rejected += 1
            continue
        if (ioc.type.value, ioc.value) in existing:
            skipped += 1
            continue
        session.add(IocRow(id=next_id, spec=ioc.model_dump(mode="json")))
        existing.add((ioc.type.value, ioc.value))
        next_id += 1
        added += 1
    audit.record(session, username=user.username, source_ip=client_ip(request), action="ioc.import", target="iocs",
                 after={"added": added, "skipped": skipped, "rejected": rejected, "source": body.source})
    session.commit()
    return {"added": added, "duplicates": skipped, "rejected": rejected}


@router.get("/api/iocs/runtime")
def runtime_iocs(_: User = Read, agent: AgentClient = Depends(get_agent)) -> list[dict]:
    return _agent(agent.runtime_iocs)


class Promote(BaseModel):
    type: str = Field(pattern="^(sha256|ip)$")
    value: str = Field(max_length=100)
    description: str = Field(default="", max_length=200)


@router.post("/api/iocs/runtime/promote")
def promote(body: Promote, request: Request, user: User = Write, session: Session = Depends(get_session)) -> dict:
    """Turn an automatic (expiring) IOC into a permanent configured one (effective on next apply)."""
    try:
        ioc = Ioc(id=_next_id(session), type=body.type, value=body.value, action=IocAction.BLOCK,
                  description=body.description or "promovido desde respuesta automática", source="auto")
    except ValidationError as exc:
        raise HTTPException(422, exc.errors(include_url=False, include_context=False)) from exc
    if (ioc.type.value, ioc.value) in _existing(session):
        raise HTTPException(status.HTTP_409_CONFLICT, "IOC already exists")
    session.add(IocRow(id=ioc.id, spec=ioc.model_dump(mode="json")))
    audit.record(session, username=user.username, source_ip=client_ip(request), action="ioc.promote",
                 target=f"ioc:{ioc.id}", after=ioc.model_dump(mode="json"))
    session.commit()
    return {"id": ioc.id, **ioc.model_dump(mode="json")}


@router.delete("/api/iocs/runtime/{type_}/{value}")
def delete_runtime(type_: str, value: str, request: Request, user: User = Respond, session: Session = Depends(get_session),
                   agent: AgentClient = Depends(get_agent)) -> dict:
    if type_ not in ("sha256", "ip"):
        raise HTTPException(422, "type must be sha256 or ip")
    result = _agent(lambda: agent.delete_runtime_ioc(type_, value))
    audit.record(session, username=user.username, source_ip=client_ip(request), action="ioc.runtime_delete",
                 target=f"{type_}:{value}")
    session.commit()
    return result


@router.get("/api/sandbox/jobs")
def sandbox_jobs(_: User = Read, agent: AgentClient = Depends(get_agent)) -> list[dict]:
    return _agent(agent.sandbox_jobs)


@router.post("/api/quarantine/{sha256}/sandbox")
def sandbox_submit(sha256: str, request: Request, user: User = Respond, session: Session = Depends(get_session),
                   agent: AgentClient = Depends(get_agent)) -> dict:
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise HTTPException(422, "invalid sha256")
    job = _agent(lambda: agent.sandbox_submit(sha256))
    audit.record(session, username=user.username, source_ip=client_ip(request), action="sandbox.submit",
                 target=f"file:{sha256}")
    session.commit()
    return job


@router.get("/api/security/responses")
def responses(_: User = Read, agent: AgentClient = Depends(get_agent), limit: int = Query(default=200, le=1000)) -> list[dict]:
    return _agent(agent.responses)[:limit]


# Playbook following spec §62 (MALWARE LOW -> LOG ... RANSOMWARE CRITICAL -> BLOCK, ISOLATE, QUARANTINE, BLOCK IOC).
RECOMMENDED_RESPONSE = [
    ResponsePolicy(name="Malware bajo: registrar", min_severity=Severity4.INFO, event_types=["file."], actions=[ResponseAction.LOG]),
    ResponsePolicy(name="Archivo sospechoso: alertar", min_severity=Severity4.WARNING, event_types=["file.", "sandbox."],
                   actions=[ResponseAction.ALERT]),
    ResponsePolicy(name="Malware alto: alertar + IOC", min_severity=Severity4.HIGH, event_types=["file.malware", "sandbox.malicious"],
                   actions=[ResponseAction.ALERT, ResponseAction.ADD_IOC], ttl_minutes=10080),
    ResponsePolicy(name="Ransomware: aislar + bloquear + IOC", min_severity=Severity4.CRITICAL,
                   event_types=["file.malware", "sandbox.malicious", "security.ransomware", "ids.alert", "ioc.hit"],
                   actions=[ResponseAction.ISOLATE_DEVICE, ResponseAction.BLOCK_REMOTE, ResponseAction.ADD_IOC, ResponseAction.ALERT],
                   ttl_minutes=1440),
    ResponsePolicy(name="Movimiento lateral: aislar", min_severity=Severity4.HIGH, event_types=["security.lateral_movement"],
                   actions=[ResponseAction.ISOLATE_DEVICE, ResponseAction.ALERT], ttl_minutes=240),
    ResponsePolicy(name="IDS alto: alertar", min_severity=Severity4.HIGH, event_types=["ids.", "ioc.hit"], actions=[ResponseAction.ALERT]),
]


@router.get("/api/security/response/recommended")
def recommended(_: User = Read) -> list[dict]:
    return [p.model_dump(mode="json") for p in RECOMMENDED_RESPONSE]


@router.post("/api/security/response/recommended")
def apply_recommended(request: Request, simulate: bool = True, user: User = Write, session: Session = Depends(get_session)) -> dict:
    """Load the spec §62 playbook into the security settings. simulate=true (default) records what
    would be done without acting, the safe way to roll it out."""
    current = settings_repo.get_model(session, settings_repo.SECURITY, SecuritySettings) or SecuritySettings()
    updated = current.model_copy(update={"response": RECOMMENDED_RESPONSE, "response_mode": "simulate" if simulate else "enforce"})
    settings_repo.put_model(session, settings_repo.SECURITY, SecuritySettings.model_validate(updated.model_dump(mode="json")))
    audit.record(session, username=user.username, source_ip=client_ip(request), action="security.response_playbook",
                 target="settings:security", after={"policies": len(RECOMMENDED_RESPONSE), "simulate": simulate})
    session.commit()
    return {"policies": len(RECOMMENDED_RESPONSE), "mode": "simulate" if simulate else "enforce", "pending_apply": True}
