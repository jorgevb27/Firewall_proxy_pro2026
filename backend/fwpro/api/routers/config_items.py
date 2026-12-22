"""CRUD for network configuration objects. Writes edit the *candidate* configuration in the
database; nothing reaches the kernel until POST /api/config/apply.

No `from __future__ import annotations` here: FastAPI must see the dynamically created body
models as real classes, not as unresolvable string annotations.
"""

from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, ValidationError, create_model
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from fwpro.api.deps import client_ip, get_session, require
from fwpro.audit import service as audit
from fwpro.database import settings as settings_repo
from fwpro.database.models import (
    AddressGroupRow,
    IocRow,
    ApplicationRow,
    DomainListRow,
    ProxyRuleRow,
    ScheduleRow,
    VlanRow,
    FirewallRuleRow,
    InterfaceRow,
    LanRow,
    NatRuleRow,
    PbrRuleRow,
    StaticRouteRow,
    User,
    WanRow,
)
from fwpro.state.models import (
    AddressGroup, Application, DomainList, Ioc, FirewallRule, Interface, Lan, NatRule, NatType, PbrRule, ProxyRule,
    Schedule, StaticRoute, Vlan, Wan,
)

MAX_ID = {Wan: 200}  # WAN ids derive fwmark/table numbers


def _input_model(model: type[BaseModel]) -> type[BaseModel]:
    """The spec model without `id` (assigned by the server), for request bodies and OpenAPI.

    Cross-field validators of the spec model run afterwards, on the full spec.
    """
    fields = {name: (f.annotation, f) for name, f in model.model_fields.items() if name != "id"}
    return create_model(f"{model.__name__}In", __config__=ConfigDict(extra="forbid"), **fields)


def _validation_error(exc: ValidationError) -> HTTPException:
    return HTTPException(422, exc.errors(include_url=False, include_context=False))


def _next_id(session: Session, row_cls, model) -> int:
    if model in MAX_ID:
        used = set(session.scalars(select(row_cls.id)))
        free = next((i for i in range(1, MAX_ID[model] + 1) if i not in used), None)
        if free is None:
            raise HTTPException(status.HTTP_409_CONFLICT, f"maximum of {MAX_ID[model]} reached")
        return free
    return (session.scalar(select(func.max(row_cls.id))) or 0) + 1


# Objects referenced by name: {kind: ((table, label, fields that hold the name), ...)}
_RULES = ((FirewallRuleRow, "firewall rule"), (ProxyRuleRow, "proxy rule"))
_REFERENCES = {
    "address_group": ("src_group", "dst_group", "src_groups"),
    "schedule": ("schedule",),
    "domain_list": ("domain_lists",),
    "application": ("applications",),
}
_DNS_REFERENCES = {"domain_list": "blocked_domain_lists", "application": "blocked_applications"}


def _used_by(session: Session, kind: str, name: str) -> list[str]:
    """Where a named object is used: removing it would leave a configuration that cannot be applied."""
    used = []
    for row_cls, label in _RULES if kind in _REFERENCES else ():
        for row in session.scalars(select(row_cls).order_by(row_cls.id)):
            values = [row.spec.get(f) for f in _REFERENCES[kind]]
            if any(name in v if isinstance(v, list) else v == name for v in values):
                used.append(f"{label} {row.id}")
    if kind in _DNS_REFERENCES:
        dns = settings_repo.get_raw(session, settings_repo.DNS) or {}
        if name in dns.get(_DNS_REFERENCES[kind], []):
            used.append("DNS settings")
    return used


def _require_unused(session: Session, kind: str, spec: dict[str, Any]) -> None:
    if used := _used_by(session, kind, spec.get("name", "")):
        raise HTTPException(status.HTTP_409_CONFLICT, f"{kind} {spec['name']!r} is in use: {', '.join(used)}")


def make_router(prefix: str, tag: str, row_cls, model: type[BaseModel], perm: str, *, on_create=None,
                unique: str | None = None) -> APIRouter:
    router = APIRouter(prefix=prefix, tags=[tag])
    has_id = "id" in model.model_fields
    InModel = _input_model(model)
    read, write = Depends(require(perm.replace(":write", ":read"))), Depends(require(perm))
    kind = tag.rstrip("s")

    def _out(row) -> dict[str, Any]:
        return {"id": row.id, **row.spec}

    def _validate(row_id: int, body: BaseModel, session: Session) -> dict[str, Any]:
        data = body.model_dump(mode="json", exclude_unset=False)
        if has_id:
            data["id"] = row_id
        try:
            spec = model.model_validate(data).model_dump(mode="json")
        except ValidationError as exc:
            raise _validation_error(exc) from exc
        if unique:
            for other in session.scalars(select(row_cls).where(row_cls.id != row_id)):
                if other.spec.get(unique) == spec[unique]:
                    raise HTTPException(status.HTTP_409_CONFLICT, f"{kind} with {unique} {spec[unique]!r} already exists")
        return spec

    @router.get("", summary=f"List {tag}")
    def list_items(_: User = read, session: Session = Depends(get_session)) -> list[dict[str, Any]]:
        return [_out(r) for r in session.scalars(select(row_cls).order_by(row_cls.id))]

    @router.get("/{item_id}", summary=f"Get {kind}")
    def get_item(item_id: int, _: User = read, session: Session = Depends(get_session)) -> dict[str, Any]:
        row = session.get(row_cls, item_id)
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"{kind} not found")
        return _out(row)

    @router.post("", status_code=201, summary=f"Create {kind}")
    def create_item(request: Request, body: InModel = Body(...), user: User = write,  # type: ignore[valid-type]
                    session: Session = Depends(get_session)) -> dict[str, Any]:
        row_id = _next_id(session, row_cls, model)
        row = row_cls(id=row_id, spec=_validate(row_id, body, session))
        session.add(row)
        session.flush()
        audit.record(session, username=user.username, source_ip=client_ip(request), action=f"{kind}.create",
                     target=f"{kind}:{row.id}", after=row.spec)
        if on_create:
            on_create(session, row, user, client_ip(request))
        session.commit()
        return _out(row)

    @router.put("/{item_id}", summary=f"Replace {kind}")
    def update_item(item_id: int, request: Request, body: InModel = Body(...), user: User = write,  # type: ignore[valid-type]
                    session: Session = Depends(get_session)) -> dict[str, Any]:
        row = session.get(row_cls, item_id)
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"{kind} not found")
        before = dict(row.spec)
        spec = _validate(item_id, body, session)
        if spec.get("name") != before.get("name"):
            _require_unused(session, kind, before)
        row.spec = spec
        audit.record(session, username=user.username, source_ip=client_ip(request), action=f"{kind}.update",
                     target=f"{kind}:{item_id}", before=before, after=row.spec)
        session.commit()
        return _out(row)

    @router.delete("/{item_id}", status_code=204, summary=f"Delete {kind}")
    def delete_item(item_id: int, request: Request, user: User = write, session: Session = Depends(get_session)) -> None:
        row = session.get(row_cls, item_id)
        if row is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"{kind} not found")
        _require_unused(session, kind, row.spec)
        audit.record(session, username=user.username, source_ip=client_ip(request), action=f"{kind}.delete",
                     target=f"{kind}:{item_id}", before=row.spec)
        session.delete(row)
        session.commit()

    return router


def _default_masquerade(session: Session, wan_row: WanRow, user: User, ip: str | None) -> None:
    """A new WAN gets a masquerade rule so LAN traffic can leave through it (editable later)."""
    nat_id = (session.scalar(select(func.max(NatRuleRow.id))) or 0) + 1
    spec = NatRule(id=nat_id, type=NatType.MASQUERADE, wan_id=wan_row.id, comment=f"auto {wan_row.spec['name']}")
    row = NatRuleRow(id=nat_id, spec=spec.model_dump(mode="json"))
    session.add(row)
    audit.record(session, username=user.username, source_ip=ip, action="nat_rule.create", target=f"nat_rule:{nat_id}",
                 after=row.spec, detail="automatic masquerade for new WAN")


routers = [
    make_router("/api/interfaces", "interfaces", InterfaceRow, Interface, "network:write"),
    make_router("/api/lans", "lans", LanRow, Lan, "network:write"),
    make_router("/api/wans", "wans", WanRow, Wan, "network:write", on_create=_default_masquerade),
    make_router("/api/routes/static", "static_routes", StaticRouteRow, StaticRoute, "network:write"),
    make_router("/api/routes/pbr", "pbr_rules", PbrRuleRow, PbrRule, "network:write"),
    make_router("/api/nat", "nat_rules", NatRuleRow, NatRule, "firewall:write"),
    make_router("/api/firewall/rules", "firewall_rules", FirewallRuleRow, FirewallRule, "firewall:write"),
    # phase 2
    make_router("/api/vlans", "vlans", VlanRow, Vlan, "network:write", unique="name"),
    make_router("/api/acl/groups", "address_groups", AddressGroupRow, AddressGroup, "firewall:write", unique="name"),
    make_router("/api/acl/schedules", "schedules", ScheduleRow, Schedule, "firewall:write", unique="name"),
    make_router("/api/domain-lists", "domain_lists", DomainListRow, DomainList, "firewall:write", unique="name"),
    make_router("/api/applications", "applications", ApplicationRow, Application, "firewall:write", unique="name"),
    make_router("/api/proxy/rules", "proxy_rules", ProxyRuleRow, ProxyRule, "firewall:write"),
    # phase 6
    make_router("/api/iocs", "iocs", IocRow, Ioc, "security:write"),
]
