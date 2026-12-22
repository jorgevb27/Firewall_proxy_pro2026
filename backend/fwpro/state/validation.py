"""Semantic validation of a DesiredState.

Pydantic validates each object in isolation; this module validates the relationships between
them (references, uniqueness, overlaps) and the safety rules that prevent an administrator from
locking themselves out of the gateway.
"""

from __future__ import annotations

from collections import Counter
from itertools import combinations

from fwpro.state.models import DesiredState, DeviceBinding, DeviceStatus, InterfaceRole, NatType, Wan


class StateValidationError(ValueError):
    def __init__(self, errors: list[str]):
        self.errors = errors
        super().__init__("; ".join(errors))


def _duplicates(values) -> list:
    return [v for v, n in Counter(values).items() if n > 1]


def _managed_wan_errors(state: DesiredState, wan: Wan) -> list[str]:
    """An address the agent will really put on the card: a wrong one would break the network."""
    if wan.address is None:
        return [f"WAN {wan.name}: a manual address is required"]
    errors: list[str] = []
    ip, net = wan.address.ip, wan.address.network
    if net.prefixlen < 31 and ip in (net.network_address, net.broadcast_address):
        errors.append(f"WAN {wan.name}: {ip} is the network or broadcast address of {net}")
    if ip == wan.gateway:
        errors.append(f"WAN {wan.name}: the address and the gateway are both {ip}")
    errors += [f"WAN {wan.name} ({net}) overlaps LAN {lan.name} ({lan.network})" for lan in state.lans if net.overlaps(lan.network)]
    if state.ha.enabled:
        # Both nodes share this configuration: they would claim the same address.
        errors.append(f"WAN {wan.name}: a manual address cannot be used with high availability; set it on each node")
    return errors


def collect_errors(state: DesiredState) -> list[str]:
    errors: list[str] = []
    roles = {i.name: i.role for i in state.interfaces}

    for name in _duplicates(i.name for i in state.interfaces):
        errors.append(f"interface {name} is defined more than once")

    # LANs
    for name in _duplicates(lan.name for lan in state.lans):
        errors.append(f"LAN name {name} is duplicated")
    for lan in state.lans:
        role = roles.get(lan.interface)
        if role is None:
            errors.append(f"LAN {lan.name}: unknown interface {lan.interface}")
        elif role not in (InterfaceRole.LAN, InterfaceRole.DMZ, InterfaceRole.MGMT):
            errors.append(f"LAN {lan.name}: interface {lan.interface} has role {role}, expected lan/dmz/mgmt")
    for a, b in combinations(state.lans, 2):
        if a.network.overlaps(b.network):
            errors.append(f"LAN {a.name} ({a.network}) overlaps LAN {b.name} ({b.network})")

    # WANs
    for wid in _duplicates(w.id for w in state.wans):
        errors.append(f"WAN id {wid} is duplicated")
    for name in _duplicates(w.name for w in state.wans):
        errors.append(f"WAN name {name} is duplicated")
    for iface in _duplicates(w.interface for w in state.wans):
        errors.append(f"interface {iface} is used by more than one WAN")
    for wan in state.wans:
        role = roles.get(wan.interface)
        if role is None:
            errors.append(f"WAN {wan.name}: unknown interface {wan.interface}")
        elif role != InterfaceRole.WAN:
            errors.append(f"WAN {wan.name}: interface {wan.interface} has role {role}, expected wan")
        if wan.address is not None and wan.gateway not in wan.address.network:
            errors.append(f"WAN {wan.name}: gateway {wan.gateway} is not in {wan.address.network}")
        if wan.manage_address:
            errors += _managed_wan_errors(state, wan)
    if state.wans and not any(w.enabled for w in state.wans):
        errors.append("at least one WAN must be enabled")

    wan_ids = {w.id for w in state.wans}

    # Routing
    for route in state.static_routes:
        if route.interface and route.interface not in roles:
            errors.append(f"static route {route.destination}: unknown interface {route.interface}")
    for rid in _duplicates(r.id for r in state.pbr_rules):
        errors.append(f"PBR rule id {rid} is duplicated")
    for rule in state.pbr_rules:
        if rule.wan_id not in wan_ids:
            errors.append(f"PBR rule {rule.id}: unknown WAN {rule.wan_id}")
        if rule.in_interface and rule.in_interface not in roles:
            errors.append(f"PBR rule {rule.id}: unknown interface {rule.in_interface}")

    # NAT
    for rid in _duplicates(r.id for r in state.nat_rules):
        errors.append(f"NAT rule id {rid} is duplicated")
    for rule in state.nat_rules:
        if rule.wan_id is not None and rule.wan_id not in wan_ids:
            errors.append(f"NAT rule {rule.id}: unknown WAN {rule.wan_id}")
        if rule.reflection:
            wan = state.wan(rule.wan_id) if rule.wan_id else None
            if rule.type != NatType.DNAT:
                errors.append(f"NAT rule {rule.id}: reflection only applies to dnat")
            elif wan is not None and wan.address is None:
                errors.append(f"NAT rule {rule.id}: reflection needs a static address on WAN {wan.name}")

    # Filter rules
    for rid in _duplicates(r.id for r in state.firewall_rules):
        errors.append(f"firewall rule id {rid} is duplicated")
    for rule in state.firewall_rules:
        for iface in (rule.in_interface, rule.out_interface):
            if iface and iface not in roles:
                errors.append(f"firewall rule {rule.id}: unknown interface {iface}")

    # Devices
    for mac in _duplicates(d.mac for d in state.devices):
        errors.append(f"device MAC {mac} is duplicated")
    active = [d for d in state.devices if d.status != DeviceStatus.UNKNOWN and d.ip is not None]
    for ip in _duplicates(d.ip for d in active):
        errors.append(f"IP {ip} is assigned to more than one managed device")
    if state.firewall.device_binding in (DeviceBinding.IP_MAC, DeviceBinding.IP):
        for d in state.devices:
            if d.status == DeviceStatus.AUTHORIZED and d.ip is None:
                errors.append(f"device {d.mac}: {state.firewall.device_binding} binding requires an IP")

    errors += _phase2_errors(state, roles)

    # Anti-lockout: management_cidrs is mandatory (model), and the compiler always emits the
    # management accept before any user input rule. Here we only check that some internal
    # interface exists from which those CIDRs can arrive.
    if not state.interfaces_with_role(InterfaceRole.LAN, InterfaceRole.MGMT, InterfaceRole.DMZ):
        errors.append("no LAN/MGMT/DMZ interface defined: management access would be impossible")

    return errors


def _phase2_errors(state: DesiredState, roles: dict) -> list[str]:
    errors: list[str] = []

    # VLANs
    for name in _duplicates(v.name for v in state.vlans):
        errors.append(f"VLAN interface {name} is defined more than once")
    for key in _duplicates((v.parent, v.vlan_id) for v in state.vlans):
        errors.append(f"VLAN {key[1]} is defined twice on {key[0]}")
    for vlan in state.vlans:
        if vlan.name not in roles:
            errors.append(f"VLAN {vlan.vlan_id}: interface {vlan.name} must also be declared in interfaces (with its role)")
        if vlan.parent == vlan.name:
            errors.append(f"VLAN {vlan.vlan_id}: parent and name are the same")
    for lan in state.lans:
        vlan = next((v for v in state.vlans if v.name == lan.interface), None)
        if vlan is not None and lan.vlan_id is not None and lan.vlan_id != vlan.vlan_id:
            errors.append(f"LAN {lan.name}: vlan_id {lan.vlan_id} differs from VLAN interface tag {vlan.vlan_id}")

    # Named objects
    for kind, items in (
        ("address group", state.address_groups),
        ("schedule", state.schedules),
        ("domain list", state.domain_lists),
        ("application", state.applications),
    ):
        for name in _duplicates(i.name for i in items):
            errors.append(f"{kind} {name} is duplicated")
        if kind in ("address group", "application"):  # become nftables set names ('-' -> '_')
            for name in _duplicates(i.name.replace("-", "_") for i in items):
                if name not in {i.name for i in items} or len([i for i in items if i.name == name]) < 2:
                    errors.append(f"{kind} names collide once '-' becomes '_': {name}")
    groups = {g.name for g in state.address_groups}
    schedules = {s.name for s in state.schedules}
    lists = {d.name for d in state.domain_lists}
    apps = {a.name: a for a in state.applications}

    def refs(owner: str, *, group=None, groups_=(), schedule=None, lists_=(), apps_=()) -> None:
        for g in ([group] if group else []) + list(groups_):
            if g not in groups:
                errors.append(f"{owner}: unknown address group {g}")
        if schedule and schedule not in schedules:
            errors.append(f"{owner}: unknown schedule {schedule}")
        for name in lists_:
            if name not in lists:
                errors.append(f"{owner}: unknown domain list {name}")
        for name in apps_:
            if name not in apps:
                errors.append(f"{owner}: unknown application {name}")

    for rule in state.firewall_rules:
        owner = f"firewall rule {rule.id}"
        refs(owner, group=rule.src_group, schedule=rule.schedule, apps_=rule.applications)
        refs(owner, group=rule.dst_group)
        for name in rule.applications:
            app = apps.get(name)
            if app is not None and not app.networks and not app.ports:
                errors.append(
                    f"{owner}: application {name} has only domain signatures; nftables cannot match it "
                    "(block it with a proxy rule or in DNS settings)"
                )

    for rid in _duplicates(r.id for r in state.proxy_rules):
        errors.append(f"proxy rule id {rid} is duplicated")
    for rule in state.proxy_rules:
        refs(f"proxy rule {rule.id}", groups_=rule.src_groups, schedule=rule.schedule,
             lists_=rule.domain_lists, apps_=rule.applications)

    refs("DNS settings", lists_=state.dns.blocked_domain_lists, apps_=state.dns.blocked_applications)

    errors += _dhcp_errors(state)

    # Services
    if state.proxy.enabled and not (state.interfaces_with_role(InterfaceRole.LAN) and state.lans):
        errors.append("the proxy needs at least one LAN interface and one LAN network")
    if state.dns.enabled and state.dns.redirect_lan_dns and not state.firewall.allow_lan_dns:
        errors.append("dns.redirect_lan_dns requires firewall.allow_lan_dns")
    for iid in _duplicates(i.id for i in state.iocs):
        errors.append(f"IOC id {iid} is duplicated")
    for key in _duplicates((i.type, i.value) for i in state.iocs):
        errors.append(f"IOC {key[0]} {key[1]} is defined more than once")
    for iface in state.security.ids_interfaces:
        if iface not in roles:
            errors.append(f"security: IDS interface {iface} is not declared in interfaces")
    if state.security.ids_mode == "ips" and not state.wans:
        errors.append("security: IPS mode needs at least one WAN (it inspects forwarded traffic)")
    mgmt = set(state.firewall.management_ports)
    if state.proxy.enabled:
        clash = mgmt & {state.proxy.explicit_port, state.proxy.http_intercept_port, state.proxy.https_intercept_port}
        if clash:
            errors.append(f"proxy ports {sorted(clash)} collide with management ports")
    errors += _ha_errors(state, roles)
    return errors


def _dhcp_errors(state: DesiredState) -> list[str]:
    dhcp = state.dhcp
    if not dhcp.enabled:
        return []
    errors: list[str] = []
    if not dhcp.scopes:
        errors.append("DHCP is enabled but no LAN has an address range")
    if not state.firewall.allow_lan_dhcp:
        errors.append("DHCP requires firewall.allow_lan_dhcp")
    if state.ha.enabled:
        errors.append("DHCP is not supported with high availability: both nodes would hand out addresses")
    for name in _duplicates(s.lan for s in dhcp.scopes):
        errors.append(f"DHCP: LAN {name} has more than one range")
    lans = {lan.name: lan for lan in state.lans}
    for s in dhcp.scopes:
        lan = lans.get(s.lan)
        if lan is None:
            errors.append(f"DHCP: LAN {s.lan} does not exist")
            continue
        net = lan.network
        if s.start not in net or s.end not in net:
            errors.append(f"DHCP {s.lan}: range {s.start}-{s.end} is outside {net}")
        elif s.start > s.end:
            errors.append(f"DHCP {s.lan}: range {s.start}-{s.end} is reversed")
        elif s.start == net.network_address or s.end == net.broadcast_address:
            errors.append(f"DHCP {s.lan}: the range includes the network or broadcast address")
        elif s.start <= lan.gateway <= s.end:
            errors.append(f"DHCP {s.lan}: the range includes the gateway {lan.gateway}")
    return errors


def _ha_errors(state: DesiredState, roles: dict) -> list[str]:  # noqa: ANN001
    ha = state.ha
    if not ha.enabled:
        return []
    errors: list[str] = []
    if not ha.sync_interface or ha.sync_interface not in roles:
        errors.append("ha: sync_interface must be one of the declared interfaces")
    if ha.primary_sync is None or ha.secondary_sync is None:
        errors.append("ha: primary_sync and secondary_sync addresses are required")
    elif ha.primary_sync.network != ha.secondary_sync.network or ha.primary_sync.ip == ha.secondary_sync.ip:
        errors.append("ha: the sync addresses must be two different hosts of the same subnet")
    lans = {lan.name: lan for lan in state.lans}
    for a in ha.lan_addresses:
        lan = lans.get(a.lan)
        if lan is None:
            errors.append(f"ha: LAN {a.lan} does not exist")
            continue
        for node, ip in (("primary", a.primary), ("secondary", a.secondary)):
            if ip not in lan.network or ip in (lan.network.network_address, lan.network.broadcast_address):
                errors.append(f"ha: {node} address {ip} is not a host of {lan.network}")
            if ip == lan.gateway:
                errors.append(f"ha: {node} address of {a.lan} cannot be the gateway (it is the virtual IP)")
        if a.primary == a.secondary:
            errors.append(f"ha: LAN {a.lan} needs a different address on each node")
    covered = {a.lan for a in ha.lan_addresses}
    for lan in state.lans:
        if lan.manage_address and lan.name not in covered:
            errors.append(f"ha: LAN {lan.name} has no node addresses (its gateway must become a virtual IP)")
    for v in ha.wan_vips:
        if state.wan(v.wan_id) is None:
            errors.append(f"ha: WAN {v.wan_id} does not exist")
        elif (w := state.wan(v.wan_id)).address is not None and w.address.ip != v.vip.ip:
            errors.append(f"ha: WAN {v.wan_id} address must be the virtual IP {v.vip.ip}")
        if not (v.primary.network == v.secondary.network == v.vip.network):
            errors.append(f"ha: WAN {v.wan_id} virtual and node addresses must share a subnet")
    if len(ha.lan_addresses) + len(ha.wan_vips) + ha.vrid - 1 > 255:
        errors.append("ha: not enough VRRP router ids from ha.vrid for every virtual IP")
    return errors


def validate_state(state: DesiredState) -> None:
    errors = collect_errors(state)
    if errors:
        raise StateValidationError(errors)
