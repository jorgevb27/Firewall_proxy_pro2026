"""Database rows <-> DesiredState."""

from __future__ import annotations

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from fwpro.database import settings as settings_repo
from fwpro.database.models import (
    AddressGroupRow,
    IocRow,
    ApplicationRow,
    Device,
    DomainListRow,
    FirewallRuleRow,
    ProxyRuleRow,
    ScheduleRow,
    VlanRow,
    InterfaceRow,
    LanRow,
    NatRuleRow,
    PbrRuleRow,
    StaticRouteRow,
    WanRow,
)
from fwpro.state.models import (
    AddressGroup,
    Ioc,
    SandboxSettings,
    Application,
    DhcpSettings,
    DnsSettings,
    DomainList,
    ProxyRule,
    ProxySettings,
    Schedule,
    Vlan,
    DesiredState,
    FirewallRule,
    FirewallSettings,
    Interface,
    Lan,
    MonitoringSettings,
    MultiWanPolicy,
    SecuritySettings,
    AntivirusSettings,
    RansomwareSettings,
    NatRule,
    PbrRule,
    StaticRoute,
    Wan,
)
from fwpro.state.models import Device as DeviceSpec

# (ORM row, state model, DesiredState field). Order matters for restore (no FKs between them).
CONFIG_TABLES = (
    (InterfaceRow, Interface, "interfaces"),
    (LanRow, Lan, "lans"),
    (WanRow, Wan, "wans"),
    (StaticRouteRow, StaticRoute, "static_routes"),
    (PbrRuleRow, PbrRule, "pbr_rules"),
    (NatRuleRow, NatRule, "nat_rules"),
    (FirewallRuleRow, FirewallRule, "firewall_rules"),
    (VlanRow, Vlan, "vlans"),
    (AddressGroupRow, AddressGroup, "address_groups"),
    (ScheduleRow, Schedule, "schedules"),
    (DomainListRow, DomainList, "domain_lists"),
    (ApplicationRow, Application, "applications"),
    (ProxyRuleRow, ProxyRule, "proxy_rules"),
    (IocRow, Ioc, "iocs"),
)

SPEC_HAS_ID = {Wan, PbrRule, NatRule, FirewallRule, ProxyRule, Ioc}


class MissingSettings(ValueError):
    pass


def build_desired_state(session: Session, version: int = 0) -> DesiredState:
    data: dict = {"version": version}
    for row_cls, _model, field in CONFIG_TABLES:
        data[field] = [r.spec for r in session.scalars(select(row_cls).order_by(row_cls.id))]
    data["devices"] = [
        DeviceSpec(mac=d.mac, ip=d.ip, hostname=_safe_label(d.hostname), status=d.status,
                   down_kbps=d.down_kbps, up_kbps=d.up_kbps).model_dump(mode="json")
        for d in session.scalars(select(Device).order_by(Device.id))
    ]
    firewall = settings_repo.get_raw(session, settings_repo.FIREWALL)
    if firewall is None:
        raise MissingSettings("firewall settings are not configured (management_cidrs is required)")
    data["firewall"] = firewall
    data["multiwan"] = settings_repo.get_raw(session, settings_repo.MULTIWAN) or MultiWanPolicy().model_dump(mode="json")
    data["proxy"] = settings_repo.get_raw(session, settings_repo.PROXY) or ProxySettings().model_dump(mode="json")
    data["dns"] = settings_repo.get_raw(session, settings_repo.DNS) or DnsSettings().model_dump(mode="json")
    data["dhcp"] = settings_repo.get_raw(session, settings_repo.DHCP) or DhcpSettings().model_dump(mode="json")
    data["monitoring"] = settings_repo.get_raw(session, settings_repo.MONITORING) or MonitoringSettings().model_dump(mode="json")
    data["security"] = settings_repo.get_raw(session, settings_repo.SECURITY) or SecuritySettings().model_dump(mode="json")
    data["antivirus"] = settings_repo.get_raw(session, settings_repo.ANTIVIRUS) or AntivirusSettings().model_dump(mode="json")
    data["ransomware"] = settings_repo.get_raw(session, settings_repo.RANSOMWARE) or RansomwareSettings().model_dump(mode="json")
    data["sandbox"] = settings_repo.get_raw(session, settings_repo.SANDBOX) or SandboxSettings().model_dump(mode="json")
    return DesiredState.model_validate(data)


def _safe_label(text: str) -> str:
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _.,:/()#-")
    return "".join(c for c in text if c in allowed)[:64]


def restore_config(session: Session, state: DesiredState) -> None:
    """Replace the network configuration in the database with `state`.

    Device inventory is deliberately NOT restored: rolling back the firewall must not
    re-authorize devices that were blocked or quarantined since that version.
    """
    for row_cls, model, field in CONFIG_TABLES:
        session.execute(delete(row_cls))
        for idx, item in enumerate(getattr(state, field), start=1):
            spec = item.model_dump(mode="json")
            row_id = spec["id"] if model in SPEC_HAS_ID else idx
            session.add(row_cls(id=row_id, spec=spec))
    settings_repo.put_model(session, settings_repo.FIREWALL, state.firewall)
    settings_repo.put_model(session, settings_repo.MULTIWAN, state.multiwan)
    settings_repo.put_model(session, settings_repo.PROXY, state.proxy)
    settings_repo.put_model(session, settings_repo.DNS, state.dns)
    settings_repo.put_model(session, settings_repo.DHCP, state.dhcp)
    settings_repo.put_model(session, settings_repo.MONITORING, state.monitoring)
    settings_repo.put_model(session, settings_repo.SECURITY, state.security)
    settings_repo.put_model(session, settings_repo.ANTIVIRUS, state.antivirus)
    settings_repo.put_model(session, settings_repo.RANSOMWARE, state.ransomware)
    settings_repo.put_model(session, settings_repo.SANDBOX, state.sandbox)
    session.flush()


# Re-exported for routers that validate settings payloads.
__all__ = ["CONFIG_TABLES", "FirewallSettings", "MissingSettings", "SPEC_HAS_ID", "build_desired_state", "restore_config"]
