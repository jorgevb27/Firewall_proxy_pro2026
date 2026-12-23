"""Local HTTP API of the agent (served on a unix socket, bearer token)."""

from __future__ import annotations

import hmac

from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from pydantic import BaseModel, Field

from fwpro.agent import nettools
from fwpro.agent.cards import card_states, detect
from fwpro.agent.service import AgentService
from fwpro.core.events import Severity
from fwpro.dhcp.dnsmasq import DHCP_UNIT, LEASES, parse_leases
from fwpro.monitoring.readers import read_interfaces, unit_active
from fwpro.state.models import DesiredState


class ApplyRequest(BaseModel):
    state: DesiredState
    confirm_timeout_s: int | None = Field(default=None, ge=10, le=3600)
    force: bool = False


class ForceWanRequest(BaseModel):
    wan_id: int


class TargetRequest(BaseModel):
    ip: str = Field(pattern=r"^\d{1,3}(\.\d{1,3}){3}$")
    ttl_minutes: int = Field(default=60, ge=1, le=10080)
    reason: str = Field(default="manual", max_length=200)
    user: str | None = Field(default=None, max_length=64)


class ReleaseRequest(BaseModel):
    kind: str = Field(pattern="^(isolated|blocked)$")
    ip: str = Field(pattern=r"^\d{1,3}(\.\d{1,3}){3}$")
    user: str | None = Field(default=None, max_length=64)


class NetToolRequest(BaseModel):
    interface: str | None = Field(default=None, pattern=nettools.IFACE_PATTERN)


class PingRequest(NetToolRequest):
    host: str = Field(pattern=nettools.HOST_PATTERN)
    count: int = Field(default=5, ge=1, le=10)


def create_agent_app(service: AgentService, token: str) -> FastAPI:
    if len(token) < 32:
        raise ValueError("agent token must be at least 32 characters")

    def auth(authorization: str = Header(default="")) -> None:
        scheme, _, supplied = authorization.partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(supplied.encode(), token.encode()):
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "invalid agent token")

    app = FastAPI(title="fwpro agent", docs_url=None, redoc_url=None, openapi_url=None, dependencies=[Depends(auth)])

    @app.get("/status")
    def get_status() -> dict:
        return service.status()

    @app.post("/apply")
    def apply(req: ApplyRequest) -> dict:
        return service.apply(req.state, confirm_timeout_s=req.confirm_timeout_s, force=req.force).to_dict()

    @app.post("/confirm")
    def confirm() -> dict:
        version = service.confirm()
        if version is None:
            raise HTTPException(status.HTTP_409_CONFLICT, "nothing awaiting confirmation")
        return {"confirmed": version}

    @app.post("/rollback")
    def rollback() -> dict:
        return service.rollback().to_dict()

    @app.get("/wans")
    def wans() -> list[dict]:
        return service.machine.snapshot() if service.machine else []

    @app.post("/wans/active")
    def force_wan(req: ForceWanRequest) -> dict:
        try:
            service.force_wan(req.wan_id)
        except ValueError as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        return {"active": req.wan_id}

    @app.get("/neighbors")
    def neighbors() -> list[dict]:
        return [n.__dict__ for n in service.neighbors()]

    @app.get("/navigation")
    def navigation(ip: str | None = None, domain: str | None = None, application: str | None = None,
                   source: str | None = None, action: str | None = None, limit: int = 200) -> list[dict]:
        return service.navigation.query(ip=ip, domain=domain, application=application, source=source,
                                        action=action, limit=min(limit, 5000))

    @app.get("/navigation/usage")
    def navigation_usage(minutes: int = 60, top: int = 20) -> dict:
        return service.navigation.usage(minutes=min(max(minutes, 1), 24 * 60), top=min(top, 200))

    @app.get("/interfaces")
    def interfaces() -> list[dict]:
        # Read live: the metrics sampler is idle until a first configuration is applied, and this
        # list is needed precisely to create that first configuration.
        states = card_states(service.runner)
        return [{"name": n, "up": i.oper_up, "state": states.get(n)} for n, i in sorted(read_interfaces(service.runner).items())]

    @app.post("/interfaces/detect")
    def detect_interfaces() -> list[dict]:
        detect(service.runner)
        return interfaces()

    @app.post("/nettools/connection")
    def nettools_connection(req: NetToolRequest) -> dict:
        return nettools.connection_test(service.runner, req.interface)

    @app.post("/nettools/ping")
    def nettools_ping(req: PingRequest) -> dict:
        return nettools.ping(service.runner, req.host, req.interface, req.count)

    @app.post("/nettools/speed")
    def nettools_speed(req: NetToolRequest) -> dict:
        try:
            return nettools.speed_test(service.runner, req.interface)
        except nettools.Busy as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc

    @app.get("/dhcp/leases")
    def dhcp_leases() -> dict:
        path = service.applier.services._real(LEASES)
        text = path.read_text(encoding="utf-8", errors="replace") if path.exists() else ""
        return {"active": unit_active(service.runner, DHCP_UNIT), "leases": parse_leases(text)}

    @app.get("/metrics/current")
    def metrics_current() -> dict:
        snap = service.metrics.latest
        return snap.to_dict() if snap else {}

    @app.get("/metrics/history")
    def metrics_history(minutes: int = 30) -> list[dict]:
        return service.metrics.history_since(min(max(minutes, 1), 60))

    @app.get("/metrics/devices")
    def metrics_devices() -> list[dict]:
        return service.metrics.devices_view()

    @app.get("/metrics/devices/{ip}")
    def metrics_device(ip: str) -> dict:
        data = service.metrics.device(ip)
        if data is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "no live data for this IP")
        data["navigation"] = service.navigation.query(ip=ip, limit=50)
        return data

    @app.get("/ha/status")
    def ha_status() -> dict:
        return service.ha_status()

    @app.get("/security/status")
    def security_status() -> dict:
        return service.security_status()

    @app.post("/security/isolate")
    def isolate(req: TargetRequest) -> dict:
        try:
            return service.isolate(req.ip, req.ttl_minutes, req.reason, req.user)
        except ValueError as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc

    @app.post("/security/block")
    def block(req: TargetRequest) -> dict:
        try:
            return service.block(req.ip, req.ttl_minutes, req.reason, req.user)
        except ValueError as exc:
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc

    @app.post("/security/release")
    def release(req: ReleaseRequest) -> dict:
        return {"released": service.release(req.kind, req.ip, req.user)}

    @app.post("/security/rules/update")
    def update_rules() -> dict:
        ok = service.security.update_rules()
        return {"ok": ok, **service.security.rules_info()}

    @app.get("/antivirus/status")
    def antivirus_status() -> dict:
        return service.antivirus_status()

    @app.get("/antivirus/scans")
    def antivirus_scans(limit: int = 200) -> dict:
        return service.files.view(limit=min(limit, 5000))

    @app.post("/antivirus/scan")
    async def antivirus_scan(request: Request, filename: str = "upload", client: str | None = None) -> dict:
        data = await request.body()
        if len(data) > 1024 * 1024 * 1024:
            raise HTTPException(413, "file too large")
        import asyncio

        result = await asyncio.to_thread(service.files.handle, data, filename=filename[:255], source="manual",
                                         client_ip=None, url=f"manual upload by {client or 'unknown'}")
        return result.to_dict()

    @app.get("/antivirus/ca")
    def inspection_ca() -> dict:
        from fwpro.proxy.squid import INSPECTION_CA_PUBLIC

        p = service.applier.services._real(INSPECTION_CA_PUBLIC)
        if not p.exists():
            raise HTTPException(status.HTTP_404_NOT_FOUND, "TLS inspection CA not generated (enable TLS inspection)")
        return {"pem": p.read_text(encoding="utf-8")}

    @app.get("/quarantine")
    def quarantine_list(limit: int = 500) -> list[dict]:
        return service.quarantine.list(limit=min(limit, 5000))

    @app.post("/quarantine/{sha256}/release")
    def quarantine_release(sha256: str, user: str | None = None) -> dict:
        if not service.quarantine.get(sha256):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "not in quarantine")
        service.quarantine.release(sha256)
        service.emit("quarantine.released", f"Archivo {sha256[:12]}… liberado (hash permitido)", Severity.WARNING,
                     sha256=sha256, by=user)
        return {"released": sha256}

    @app.delete("/quarantine/{sha256}")
    def quarantine_delete(sha256: str, user: str | None = None) -> dict:
        if not service.quarantine.delete(sha256):
            raise HTTPException(status.HTTP_404_NOT_FOUND, "not in quarantine")
        service.emit("quarantine.deleted", f"Archivo {sha256[:12]}… eliminado de la cuarentena", Severity.INFO,
                     sha256=sha256, by=user)
        return {"deleted": sha256}

    @app.get("/sandbox/jobs")
    def sandbox_jobs(limit: int = 200) -> list[dict]:
        return service.sandbox.view(limit=min(limit, 2000))

    @app.post("/quarantine/{sha256}/sandbox")
    def quarantine_sandbox(sha256: str) -> dict:
        state = service.store.current()
        if state is None or not state.sandbox.enabled:
            raise HTTPException(status.HTTP_409_CONFLICT, "sandbox is not enabled")
        job = service.submit_quarantined(sha256)
        if job is None:
            raise HTTPException(status.HTTP_409_CONFLICT, "file not in quarantine, too large, or already being analysed")
        return job

    @app.get("/iocs/runtime")
    def runtime_iocs() -> list[dict]:
        return service.runtime_iocs.list()

    @app.delete("/iocs/runtime/{type_}/{value}")
    def delete_runtime_ioc(type_: str, value: str) -> dict:
        removed = service.runtime_iocs.remove(type_, value)
        if type_ == "ip":
            service.dynamic.remove("blocked", value)
        return {"removed": removed}

    @app.get("/security/responses")
    def responses(limit: int = 200) -> list[dict]:
        return list(service.security.responses)[: min(limit, 1000)]

    @app.get("/events")
    def events(after: int = 0, limit: int = 500) -> list[dict]:
        return service.events.read_after(after, min(limit, 5000))

    return app
