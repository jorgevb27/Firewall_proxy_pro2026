"""Navigation control (spec §16), application usage (spec §17), list import and catalog seeding.

Per-request navigation data lives in the agent (bounded window + JSONL); it is not stored in
PostgreSQL (spec §46). Phase 3 ships it to the high-volume log store for long-term reports.
"""

from fastapi import APIRouter, Body, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from fwpro.agent.client import AgentClient, AgentUnavailable
from fwpro.api.deps import client_ip, get_agent, get_session, require
from fwpro.applications.catalog import BUILTIN
from fwpro.audit import service as audit
from fwpro.database.models import ApplicationRow, Device, DomainListRow, User
from fwpro.state.models import DomainList, normalize_domain

router = APIRouter(tags=["navigation"])


def _agent(fn):
    try:
        return fn()
    except AgentUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc


def _hostnames(session: Session) -> dict[str, str]:
    out = {}
    for d in session.scalars(select(Device)):
        for ip in (d.ip, d.last_ip):
            if ip and d.hostname:
                out.setdefault(ip, d.hostname)
    return out


@router.get("/api/navigation")
def navigation(
    _: User = Depends(require("events:read")),
    session: Session = Depends(get_session),
    agent: AgentClient = Depends(get_agent),
    ip: str | None = Query(default=None, max_length=15),
    domain: str | None = Query(default=None, max_length=253),
    application: str | None = Query(default=None, max_length=32),
    source: str | None = Query(default=None, pattern="^(proxy|dns)$"),
    action: str | None = Query(default=None, pattern="^(allow|deny|blocked|resolved)$"),
    limit: int = Query(default=200, le=5000),
) -> list[dict]:
    params = {k: v for k, v in {"ip": ip, "domain": domain, "application": application, "source": source,
                                "action": action, "limit": limit}.items() if v is not None}
    records = _agent(lambda: agent.navigation(params))
    names = _hostnames(session)
    for r in records:
        r["hostname"] = names.get(r.get("client_ip"))
    return records


@router.get("/api/applications/usage")
def application_usage(
    _: User = Depends(require("events:read")),
    session: Session = Depends(get_session),
    agent: AgentClient = Depends(get_agent),
    minutes: int = Query(default=60, ge=1, le=1440),
) -> dict:
    usage = _agent(lambda: agent.navigation_usage(minutes))
    names = _hostnames(session)
    for d in usage.get("top_devices", []):
        d["hostname"] = names.get(d["ip"])
    return usage


@router.post("/api/applications/seed")
def seed_applications(request: Request, user: User = Depends(require("firewall:write")),
                      session: Session = Depends(get_session)) -> dict:
    """Add the built-in signatures that are not in the database yet (existing ones are kept)."""
    existing = {r.spec.get("name") for r in session.scalars(select(ApplicationRow))}
    next_id = (session.scalar(select(func.max(ApplicationRow.id))) or 0) + 1
    added = []
    for app in BUILTIN:
        if app.name in existing:
            continue
        session.add(ApplicationRow(id=next_id, spec=app.model_dump(mode="json")))
        next_id += 1
        added.append(app.name)
    audit.record(session, username=user.username, source_ip=client_ip(request), action="application.seed",
                 target="applications", after={"added": added})
    session.commit()
    return {"added": added, "kept": sorted(existing - {None})}


class ImportRequest(BaseModel):
    text: str = Field(max_length=20_000_000)
    mode: str = Field(default="append", pattern="^(append|replace)$")


def parse_domain_text(text: str) -> tuple[list[str], int]:
    """Accept one domain per line, `#` comments, hosts-file lines (`0.0.0.0 ads.example`) and
    adblock-style `||domain^`. Returns (valid domains, number of rejected lines)."""
    domains, rejected = [], 0
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        token = line.split()[-1]
        if token.startswith("||"):
            token = token[2:].rstrip("^")
        try:
            domains.append(normalize_domain(token))
        except ValueError:
            rejected += 1
    return list(dict.fromkeys(domains)), rejected


@router.post("/api/domain-lists/{list_id}/import")
def import_domains(list_id: int, request: Request, body: ImportRequest = Body(...),
                   user: User = Depends(require("firewall:write")), session: Session = Depends(get_session)) -> dict:
    row = session.get(DomainListRow, list_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "domain list not found")
    imported, rejected = parse_domain_text(body.text)
    before = len(row.spec.get("domains", []))
    current = [] if body.mode == "replace" else row.spec.get("domains", [])
    spec = DomainList.model_validate({**row.spec, "domains": list(dict.fromkeys(current + imported))})
    row.spec = spec.model_dump(mode="json")
    audit.record(session, username=user.username, source_ip=client_ip(request), action="domain_list.import",
                 target=f"domain_list:{list_id}",
                 before={"count": before}, after={"count": len(spec.domains), "mode": body.mode, "rejected": rejected})
    session.commit()
    return {"domains": len(spec.domains), "imported": len(imported), "rejected_lines": rejected}
