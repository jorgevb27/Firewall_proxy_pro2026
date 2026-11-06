"""Compile routing (per-WAN tables, policy rules, static routes) into `ip -batch` lines.

Ownership: fwpro owns `ip rule` priorities RULE_PRIO_MIN..RULE_PRIO_MAX and routing tables
100+wan_id. The agent removes everything inside those ranges before adding the plan, so stale
rules never accumulate. Nothing outside those ranges is modified, except the main-table default
route, which is replaced so that the gateway's own traffic follows the active WAN.

Rule layout:
  9000         lookup main suppress_prefixlength 0  -> connected/LAN/static routes always win
  9100 + id    oif <wan-if> lookup <table>          -> health probes bound to a WAN device
  9200 + id    from <wan-ip> lookup <table>         -> traffic sourced from a static WAN address
  9500 + id    fwmark <mark> lookup <table>         -> LAN traffic marked by nftables (PBR / LB)
"""

from __future__ import annotations

from dataclasses import dataclass

from fwpro.multiwan.policy import WanRuntime, effective_wans
from fwpro.state.models import DesiredState

RULE_PRIO_MIN = 9000
RULE_PRIO_MAX = 9999
TABLE_MIN = 101
TABLE_MAX = 300


@dataclass(frozen=True)
class RoutingPlan:
    rules: tuple[str, ...]
    routes: tuple[str, ...]
    managed_tables: tuple[int, ...]  # tables to flush before adding routes

    def batch(self) -> str:
        """Commands for `ip -batch -` (without flushes, which the applier performs first)."""
        return "\n".join((*self.routes, *self.rules)) + "\n"


def compile_routing(state: DesiredState, runtime: WanRuntime | None = None) -> RoutingPlan:
    runtime = runtime or WanRuntime.all_healthy(state)
    eff = effective_wans(state, runtime)
    rules: list[str] = [f"rule add priority {RULE_PRIO_MIN} lookup main suppress_prefixlength 0"]
    routes: list[str] = []
    tables: list[int] = []

    for wan in sorted(state.wans, key=lambda w: w.id):
        tables.append(wan.table)
        if not wan.enabled:
            continue
        # `onlink`: the gateway does not need a connected route inside this table (works with DHCP).
        routes.append(f"route replace default via {wan.gateway} dev {wan.interface} onlink table {wan.table}")
        rules.append(f"rule add priority {9100 + wan.id} oif {wan.interface} lookup {wan.table}")
        if wan.address is not None:
            rules.append(f"rule add priority {9200 + wan.id} from {wan.address.ip} lookup {wan.table}")
        rules.append(f"rule add priority {9500 + wan.id} fwmark {wan.fwmark:#x} lookup {wan.table}")

    for route in state.static_routes:
        parts = [f"route replace {route.destination}"]
        if route.gateway:
            parts.append(f"via {route.gateway}")
        if route.interface:
            parts.append(f"dev {route.interface}")
        parts.append(f"metric {route.metric}")
        routes.append(" ".join(parts))

    if eff.primary is not None:
        p = eff.primary
        routes.append(f"route replace default via {p.gateway} dev {p.interface} onlink")

    return RoutingPlan(tuple(rules), tuple(routes), tuple(tables))
