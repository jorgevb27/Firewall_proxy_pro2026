"""Firewall/multi-WAN settings and live WAN status (proxied from the agent).

No `from __future__ import annotations`: the settings endpoints use their model as a runtime
annotation, which FastAPI must be able to resolve.
"""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from fwpro.agent.client import AgentClient, AgentUnavailable
from fwpro.api.deps import client_ip, get_agent, get_session, require
from fwpro.audit import service as audit
from fwpro.database import settings as settings_repo
from fwpro.database.models import User
from fwpro.state.models import (
    AntivirusSettings, DhcpSettings, DnsSettings, FirewallSettings, MonitoringSettings, MultiWanPolicy, ProxySettings,
    RansomwareSettings, SandboxSettings, SecuritySettings,
)

router = APIRouter(tags=["network"])


def _agent_call(fn):
    try:
        return fn()
    except AgentUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc


@router.get("/api/wans/status")
def wan_status(_: User = Depends(require("network:read")), agent: AgentClient = Depends(get_agent)) -> list[dict]:
    """Live health as seen by the data plane (latency, loss, jitter, state, active)."""
    return _agent_call(agent.wans)


class ActiveWan(BaseModel):
    wan_id: int


@router.post("/api/wans/active")
def set_active_wan(body: ActiveWan, request: Request, user: User = Depends(require("network:write")),
                   agent: AgentClient = Depends(get_agent), session: Session = Depends(get_session)) -> dict:
    """Manual failover/failback to a healthy WAN."""
    result = _agent_call(lambda: agent.force_wan(body.wan_id))
    audit.record(session, username=user.username, source_ip=client_ip(request), action="wan.force_active",
                 target=f"wan:{body.wan_id}")
    session.commit()
    return result


def _settings_endpoints(path: str, key: str, model, perm: str, default=None) -> None:
    @router.get(path, response_model=model, name=f"get_{key}")
    def get_settings(_: User = Depends(require(perm.replace(":write", ":read"))), session: Session = Depends(get_session)):
        value = settings_repo.get_model(session, key, model)
        if value is None:
            if default is None:
                raise HTTPException(status.HTTP_404_NOT_FOUND, f"{key} settings not configured yet")
            return default()
        return value

    @router.put(path, response_model=model, name=f"put_{key}")
    def put_settings(body: model, request: Request, user: User = Depends(require(perm)),  # type: ignore[valid-type]
                     session: Session = Depends(get_session)):
        before = settings_repo.get_raw(session, key)
        settings_repo.put_model(session, key, body)
        audit.record(session, username=user.username, source_ip=client_ip(request), action=f"settings.{key}",
                     target=f"settings:{key}", before=before, after=body.model_dump(mode="json"))
        session.commit()
        return body


_settings_endpoints("/api/firewall/settings", settings_repo.FIREWALL, FirewallSettings, "firewall:write")
_settings_endpoints("/api/multiwan/policy", settings_repo.MULTIWAN, MultiWanPolicy, "network:write", default=MultiWanPolicy)
_settings_endpoints("/api/proxy/settings", settings_repo.PROXY, ProxySettings, "firewall:write", default=ProxySettings)
_settings_endpoints("/api/dns/settings", settings_repo.DNS, DnsSettings, "firewall:write", default=DnsSettings)
_settings_endpoints("/api/dhcp/settings", settings_repo.DHCP, DhcpSettings, "network:write", default=DhcpSettings)
_settings_endpoints("/api/monitoring/settings", settings_repo.MONITORING, MonitoringSettings, "network:write", default=MonitoringSettings)
_settings_endpoints("/api/security/settings", settings_repo.SECURITY, SecuritySettings, "security:write", default=SecuritySettings)
_settings_endpoints("/api/antivirus/settings", settings_repo.ANTIVIRUS, AntivirusSettings, "security:write", default=AntivirusSettings)
_settings_endpoints("/api/ransomware/settings", settings_repo.RANSOMWARE, RansomwareSettings, "security:write", default=RansomwareSettings)
_settings_endpoints("/api/sandbox/settings", settings_repo.SANDBOX, SandboxSettings, "security:write", default=SandboxSettings)
