"""System administration (phase 8): security policy, data retention, users without MFA, HA status."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from fwpro.agent.api import NetToolRequest, PingRequest
from fwpro.agent.client import AgentUnavailable
from fwpro.api.deps import AppContext, client_ip, ctx, get_session, require
from fwpro.audit import service as audit
from fwpro.database import retention
from fwpro.database import settings as settings_repo
from fwpro.database.models import User
from fwpro.security import policy
from fwpro.security.policy import SecurityPolicy

router = APIRouter(prefix="/api/system", tags=["system"])
Manage = Depends(require("users:manage"))


@router.get("/security-policy")
def get_policy(_: User = Manage, session: Session = Depends(get_session)) -> dict:
    p = policy.load(session)
    required = {r.value for r in p.mfa_required_roles}
    missing = [u.username for u in session.scalars(select(User).where(User.is_active.is_(True)).order_by(User.username))
               if u.role in required and not u.mfa_enabled]
    return {**p.model_dump(mode="json"), "users_without_mfa": missing}


@router.put("/security-policy")
def put_policy(body: SecurityPolicy, request: Request, user: User = Manage, session: Session = Depends(get_session)) -> dict:
    before = settings_repo.get_raw(session, settings_repo.SECURITY_POLICY)
    settings_repo.put_model(session, settings_repo.SECURITY_POLICY, body)
    audit.record(session, username=user.username, source_ip=client_ip(request), action="security_policy.update",
                 target="security_policy", before=before, after=body.model_dump(mode="json"))
    session.commit()
    return get_policy(user, session)


@router.post("/retention/run")
def run_retention(request: Request, user: User = Manage, session: Session = Depends(get_session)) -> dict:
    deleted = retention.purge(session, policy.load(session))
    audit.record(session, username=user.username, source_ip=client_ip(request), action="retention.run", target="database",
                 after=deleted)
    session.commit()
    return {"deleted": deleted}


def _safe(fn) -> dict:  # noqa: ANN001
    try:
        return fn()
    except AgentUnavailable as exc:
        return {"error": str(exc)}


VIRTUAL_IFACES = ("lo", "veth", "br-", "docker", "ifb", "virbr", "tun", "tap")


def _cards(call) -> list[dict]:  # noqa: ANN001
    try:
        found = call()
    except AgentUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    return [i for i in found if not i["name"].startswith(VIRTUAL_IFACES)]


@router.get("/interfaces")
def system_interfaces(_: User = Depends(require("network:read")), c: AppContext = Depends(ctx)) -> list[dict]:
    """Network cards of the gateway (from the agent), so the dashboard can offer them in a list."""
    return _cards(c.agent.interfaces)


@router.post("/interfaces/detect")
def detect_interfaces(_: User = Depends(require("network:write")), c: AppContext = Depends(ctx)) -> list[dict]:
    """Same list after looking for cables, which powers on for a moment the cards that are off."""
    return _cards(c.agent.detect_interfaces)


def _nettool(tool: str, body: NetToolRequest, request: Request, user: User, session: Session, c: AppContext) -> dict:
    """Tests run by the agent. Audited: they send traffic from the gateway to a host the user chooses."""
    params = body.model_dump(mode="json")
    try:
        result = c.agent.nettool(tool, params)
    except AgentUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    audit.record(session, username=user.username, source_ip=client_ip(request), action=f"nettools.{tool}",
                 target=str(params.get("host") or body.interface or "auto"), result="success" if result.get("ok") else "failure")
    session.commit()
    return result


@router.post("/nettools/connection")
def connection_test(body: NetToolRequest, request: Request, user: User = Depends(require("network:write")),
                    session: Session = Depends(get_session), c: AppContext = Depends(ctx)) -> dict:
    return _nettool("connection", body, request, user, session, c)


@router.post("/nettools/speed")
def speed_test(body: NetToolRequest, request: Request, user: User = Depends(require("network:write")),
               session: Session = Depends(get_session), c: AppContext = Depends(ctx)) -> dict:
    return _nettool("speed", body, request, user, session, c)


@router.post("/nettools/ping")
def ping_host(body: PingRequest, request: Request, user: User = Depends(require("network:write")),
              session: Session = Depends(get_session), c: AppContext = Depends(ctx)) -> dict:
    return _nettool("ping", body, request, user, session, c)


@router.get("/ha")
def ha_status(_: User = Depends(require("network:read")), c: AppContext = Depends(ctx)) -> dict:
    """Both nodes as seen from this control plane, and the configuration sync state."""
    peer = c.peer_sync.peer
    return {
        "local": _safe(c.agent.ha_status),
        "peer": _safe(peer.ha_status) if peer is not None else None,
        "sync": c.peer_sync.last,
    }


@router.post("/ha/sync")
def ha_sync_now(request: Request, user: User = Depends(require("config:apply")), session: Session = Depends(get_session),
                c: AppContext = Depends(ctx)) -> dict:
    result = c.peer_sync.tick()
    audit.record(session, username=user.username, source_ip=client_ip(request), action="ha.sync", target="peer",
                 result="success" if result.get("state") in ("in_sync", "disabled") else "failure", detail=str(result.get("error") or ""))
    session.commit()
    return result
