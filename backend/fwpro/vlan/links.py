"""VLAN sub-interfaces and LAN gateway addresses (spec §3, VLAN 10/20/30 on a trunk).

Ownership: interfaces created by fwpro carry the alias ALIAS. Only those are ever modified or
deleted; an existing interface with the same name that fwpro did not create is reported as a
conflict instead of being replaced. Addresses are added/replaced, never removed (an unknown
address could be the administrator's management IP). The exception is a manual WAN address that
fwpro itself assigned: the applier removes it when it leaves the configuration.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from fwpro.agent.runner import CommandRunner, check
from fwpro.state.models import DesiredState, HaNode, Vlan

ALIAS = "fwpro-managed"


class LinkConflict(RuntimeError):
    pass


@dataclass(frozen=True)
class LinkPlan:
    vlans: tuple[Vlan, ...]
    addresses: tuple[tuple[str, str], ...]  # (interface, "gateway/prefix")


def wan_addresses(state: DesiredState) -> tuple[tuple[str, str], ...]:
    """(interface, "ip/prefix") of the WANs whose address is assigned by the agent."""
    if state.ha.enabled:
        return ()
    return tuple((w.interface, str(w.address)) for w in state.wans if w.enabled and w.manage_address and w.address)


def compile_links(state: DesiredState, node: HaNode | None = None) -> LinkPlan:
    if state.ha.enabled:
        # HA: each node keeps its own address; the gateway is a virtual IP moved by keepalived.
        from fwpro.ha.render import current_node, node_addresses

        addresses = tuple(node_addresses(state, node or current_node()))
    else:
        addresses = tuple(
            (lan.interface, f"{lan.gateway}/{lan.network.prefixlen}") for lan in state.lans if lan.manage_address
        )
    return LinkPlan(tuple(sorted(state.vlans, key=lambda v: v.name)), addresses + wan_addresses(state))


def _vlan_info(link: dict) -> tuple[str | None, int | None, str | None]:
    info = link.get("linkinfo") or {}
    return info.get("info_kind"), (info.get("info_data") or {}).get("id"), link.get("link")


def apply_links(runner: CommandRunner, plan: LinkPlan) -> list[str]:
    """Converge links to the plan. Returns a human-readable list of changes."""
    links = {l["ifname"]: l for l in json.loads(check(runner.run(["ip", "-j", "-d", "link", "show"])).stdout or "[]")}
    changes: list[str] = []
    wanted = {v.name for v in plan.vlans}

    for vlan in plan.vlans:
        current = links.get(vlan.name)
        if current is not None:
            if _vlan_info(current) == ("vlan", vlan.vlan_id, vlan.parent):
                pass
            elif current.get("ifalias") == ALIAS:
                check(runner.run(["ip", "link", "del", "dev", vlan.name]))
                current = None
                changes.append(f"recreated {vlan.name}")
            else:
                raise LinkConflict(f"interface {vlan.name} exists and was not created by fwpro; refusing to replace it")
        if current is None:
            if vlan.parent not in links:
                raise LinkConflict(f"VLAN {vlan.vlan_id}: parent interface {vlan.parent} does not exist")
            # A VLAN cannot be brought up on a card that is administratively down.
            check(runner.run(["ip", "link", "set", "dev", vlan.parent, "up"]))
            check(runner.run(["ip", "link", "add", "link", vlan.parent, "name", vlan.name, "type", "vlan", "id", str(vlan.vlan_id)]))
            changes.append(f"created {vlan.name} (vlan {vlan.vlan_id} on {vlan.parent})")
        check(runner.run(["ip", "link", "set", "dev", vlan.name, "alias", ALIAS]))
        check(runner.run(["ip", "link", "set", "dev", vlan.name, "up"]))

    for name, link in links.items():
        if link.get("ifalias") == ALIAS and name not in wanted:
            check(runner.run(["ip", "link", "del", "dev", name]))
            changes.append(f"deleted stale {name}")

    for iface, cidr in plan.addresses:
        check(runner.run(["ip", "addr", "replace", cidr, "dev", iface]))
        check(runner.run(["ip", "link", "set", "dev", iface, "up"]))
    return changes
