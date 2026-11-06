"""Per-device bandwidth limits with Linux traffic control (spec §19 "Limitar velocidad").

At the LAN boundary, like the accounting sets, so forwarded and proxied traffic are both covered:

  download (to the device)    HTB on the LAN interface egress, class per device, u32 `ip dst`
  upload (from the device)    LAN ingress redirected (act_mirred) to an IFB device; HTB on the
                              IFB egress, class per device, u32 `ip src`

Shaping (queue + rate) rather than policing: TCP backs off smoothly instead of suffering bursts
of drops; fq_codel on each limited class keeps latency low under load.

Ownership: fwpro's root qdisc uses handle 7f0: and its IFB devices are named fwifb<N> with alias
fwpro-managed. Qdiscs with another handle are never touched. Verified with real traffic in the
integration test (a 1 Mbit/s limit measured at ~0.96 Mbit/s).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from ipaddress import IPv4Address

from fwpro.agent.runner import CommandRunner, check
from fwpro.state.models import DesiredState, InterfaceRole

HANDLE = "7f0"
ALIAS = "fwpro-managed"
DEFAULT_CLASS = "ffff"
UNLIMITED = "10gbit"


@dataclass
class IfacePlan:
    interface: str
    ifb: str
    down: list[tuple[str, int]] = field(default_factory=list)  # (ip, kbit/s)
    up: list[tuple[str, int]] = field(default_factory=list)


@dataclass(frozen=True)
class ShapingPlan:
    interfaces: tuple[IfacePlan, ...]
    managed: tuple[str, ...]  # every internal interface fwpro may have shaped before

    @property
    def empty(self) -> bool:
        return not any(p.down or p.up for p in self.interfaces)


def compile_shaping(state: DesiredState) -> ShapingPlan:
    internal = sorted(i.name for i in state.interfaces_with_role(InterfaceRole.LAN, InterfaceRole.DMZ, InterfaceRole.MGMT))
    plans = {name: IfacePlan(name, f"fwifb{idx}") for idx, name in enumerate(internal)}
    lan_of = [(lan.network, lan.interface) for lan in state.lans if lan.interface in plans]
    for d in sorted(state.devices, key=lambda d: d.mac):
        if d.ip is None or (d.down_kbps is None and d.up_kbps is None):
            continue
        iface = next((i for net, i in lan_of if IPv4Address(d.ip) in net), None)
        if iface is None:
            continue  # the device is not on a LAN the gateway serves directly
        if d.down_kbps:
            plans[iface].down.append((str(d.ip), d.down_kbps))
        if d.up_kbps:
            plans[iface].up.append((str(d.ip), d.up_kbps))
    return ShapingPlan(tuple(p for p in plans.values() if p.down or p.up), tuple(internal))


def _htb(dev: str, entries: list[tuple[str, int]], direction: str) -> list[str]:
    lines = [
        f"qdisc add dev {dev} root handle {HANDLE}: htb default {DEFAULT_CLASS}",
        f"class add dev {dev} parent {HANDLE}: classid {HANDLE}:{DEFAULT_CLASS} htb rate {UNLIMITED} quantum 1514",
    ]
    for n, (ip, kbps) in enumerate(entries, start=0x10):
        cls = f"{HANDLE}:{n:x}"
        lines += [
            f"class add dev {dev} parent {HANDLE}: classid {cls} htb rate {kbps}kbit ceil {kbps}kbit quantum 1514",
            f"qdisc add dev {dev} parent {cls} fq_codel",
            f"filter add dev {dev} parent {HANDLE}: protocol ip prio 10 u32 match ip {direction} {ip}/32 flowid {cls}",
        ]
    return lines


def render_batch(plan: ShapingPlan) -> str:
    lines: list[str] = []
    for p in plan.interfaces:
        if p.down:
            lines += _htb(p.interface, p.down, "dst")
        if p.up:
            lines += [
                f"qdisc add dev {p.interface} handle ffff: ingress",
                f"filter add dev {p.interface} parent ffff: protocol ip prio 10 u32 match u32 0 0 "
                f"action mirred egress redirect dev {p.ifb}",
            ]
            lines += _htb(p.ifb, p.up, "src")
    return "\n".join(lines) + ("\n" if lines else "")


def _qdiscs(runner: CommandRunner, dev: str) -> list[dict]:
    res = runner.run(["tc", "-j", "qdisc", "show", "dev", dev])
    if not res.ok:
        return []
    try:
        return json.loads(res.stdout or "[]")
    except ValueError:
        return []


def apply_shaping(runner: CommandRunner, plan: ShapingPlan) -> None:
    links = {l["ifname"]: l for l in json.loads(check(runner.run(["ip", "-j", "link", "show"])).stdout or "[]")}

    # 1. Remove what fwpro installed before (only our handle / our IFBs).
    for dev in plan.managed:
        if dev not in links:
            continue
        qd = _qdiscs(runner, dev)
        if any(q.get("root") and q.get("handle") == f"{HANDLE}:" for q in qd):
            check(runner.run(["tc", "qdisc", "del", "dev", dev, "root"]))
        if any(q.get("kind") == "ingress" for q in qd):
            # Only remove an ingress qdisc whose filter redirects to one of fwpro's IFB devices.
            filters = runner.run(["tc", "filter", "show", "dev", dev, "parent", "ffff:"])
            if filters.ok and "fwifb" in filters.stdout:
                check(runner.run(["tc", "qdisc", "del", "dev", dev, "ingress"]))
    wanted_ifb = {p.ifb for p in plan.interfaces if p.up}
    for name, link in links.items():
        if name.startswith("fwifb") and link.get("ifalias") == ALIAS and name not in wanted_ifb:
            check(runner.run(["ip", "link", "del", "dev", name]))

    # 2. Create the IFB devices and install the plan in one batch.
    for ifb in sorted(wanted_ifb):
        if ifb not in links:
            check(runner.run(["ip", "link", "add", ifb, "type", "ifb"]))
        check(runner.run(["ip", "link", "set", "dev", ifb, "alias", ALIAS]))
        check(runner.run(["ip", "link", "set", "dev", ifb, "up"]))
        if any(q.get("root") and q.get("handle") == f"{HANDLE}:" for q in _qdiscs(runner, ifb)):
            check(runner.run(["tc", "qdisc", "del", "dev", ifb, "root"]))
    batch = render_batch(plan)
    if batch:
        check(runner.run(["tc", "-batch", "-"], input=batch))


def verify_shaping(runner: CommandRunner, plan: ShapingPlan) -> None:
    for p in plan.interfaces:
        devices = ([p.interface] if p.down else []) + ([p.ifb] if p.up else [])
        for dev in devices:
            if not any(q.get("root") and q.get("handle") == f"{HANDLE}:" for q in _qdiscs(runner, dev)):
                raise RuntimeError(f"bandwidth shaping missing on {dev}")
