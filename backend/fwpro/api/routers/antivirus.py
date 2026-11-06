"""Antivirus, Secure File Gateway and Quarantine Center (spec §21-§26, §34, §49, §69 "ANALIZAR ARCHIVO").

Quarantined files live on the gateway (agent); the API proxies and audits every action. Releasing a
file requires security:respond (spec §49: never without the proper permissions).
"""

import re

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from fwpro.agent.client import AgentClient, AgentUnavailable
from fwpro.api.deps import client_ip, get_agent, get_session, require
from fwpro.audit import service as audit
from fwpro.database.models import User

router = APIRouter(tags=["antivirus"])
Read, Respond = Depends(require("security:read")), Depends(require("security:respond"))
_SHA = re.compile(r"^[0-9a-f]{64}$")
MAX_UPLOAD = 200 * 1024 * 1024


def _agent(fn):
    try:
        return fn()
    except AgentUnavailable as exc:
        if "404" in str(exc):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "not found") from exc
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc


def _sha(sha256: str) -> str:
    if not _SHA.match(sha256):
        raise HTTPException(422, "invalid sha256")
    return sha256


@router.get("/api/antivirus/status")
def av_status(_: User = Read, agent: AgentClient = Depends(get_agent)) -> dict:
    return _agent(agent.antivirus_status)


@router.get("/api/antivirus/scans")
def av_scans(_: User = Read, agent: AgentClient = Depends(get_agent), limit: int = Query(default=200, le=5000)) -> dict:
    return _agent(lambda: agent.antivirus_scans(limit))


@router.post("/api/antivirus/scan")
async def av_scan(request: Request, filename: str = Query(default="upload", max_length=255), user: User = Respond,
                  session: Session = Depends(get_session), agent: AgentClient = Depends(get_agent)) -> dict:
    """Analyse a file on demand. The body is the raw file. Detections go to quarantine like any other."""
    data = await request.body()
    if not data:
        raise HTTPException(422, "empty file")
    if len(data) > MAX_UPLOAD:
        raise HTTPException(413, "file too large")
    result = _agent(lambda: agent.scan_file(data, filename, user.username))
    audit.record(session, username=user.username, source_ip=client_ip(request), action="antivirus.scan",
                 target=f"file:{result.get('sha256')}", after={"filename": filename, "verdict": result.get("verdict")})
    session.commit()
    return result


@router.get("/api/antivirus/ca.crt", response_class=PlainTextResponse)
def inspection_ca(agent: AgentClient = Depends(get_agent)) -> PlainTextResponse:
    """Public certificate of the TLS inspection CA, for distribution to the clients (spec §34).
    Public on purpose: it is a certificate, not a secret, and clients need it before logging in."""
    pem = _agent(agent.inspection_ca)["pem"]
    return PlainTextResponse(pem, media_type="application/x-x509-ca-cert",
                             headers={"Content-Disposition": 'attachment; filename="sistema-pro-inspection-ca.crt"'})


@router.get("/api/quarantine")
def quarantine(_: User = Read, agent: AgentClient = Depends(get_agent)) -> list[dict]:
    return _agent(agent.quarantine)


@router.post("/api/quarantine/{sha256}/release")
def release(sha256: str, request: Request, user: User = Respond, session: Session = Depends(get_session),
            agent: AgentClient = Depends(get_agent)) -> dict:
    result = _agent(lambda: agent.quarantine_release(_sha(sha256), user.username))
    audit.record(session, username=user.username, source_ip=client_ip(request), action="quarantine.release",
                 target=f"file:{sha256}")
    session.commit()
    return result


@router.delete("/api/quarantine/{sha256}")
def delete(sha256: str, request: Request, user: User = Respond, session: Session = Depends(get_session),
           agent: AgentClient = Depends(get_agent)) -> dict:
    result = _agent(lambda: agent.quarantine_delete(_sha(sha256), user.username))
    audit.record(session, username=user.username, source_ip=client_ip(request), action="quarantine.delete",
                 target=f"file:{sha256}")
    session.commit()
    return result
