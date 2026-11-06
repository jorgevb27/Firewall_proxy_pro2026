"""ARP/neighbor table observation, the raw input for device discovery (spec §7)."""

from __future__ import annotations

import json
from dataclasses import dataclass

from fwpro.agent.runner import CommandRunner, check
from fwpro.state.models import normalize_mac

_IGNORED_STATES = {"FAILED", "INCOMPLETE", "NOARP"}


@dataclass(frozen=True)
class Neighbor:
    ip: str
    mac: str
    interface: str
    state: str


def parse_neighbors(raw: str, interfaces: set[str] | None = None) -> list[Neighbor]:
    out = []
    for entry in json.loads(raw or "[]"):
        mac, ip, dev = entry.get("lladdr"), entry.get("dst"), entry.get("dev")
        states = set(entry.get("state", []))
        if not mac or not ip or ":" in ip or states & _IGNORED_STATES:  # IPv4 with a resolved MAC only
            continue
        if interfaces is not None and dev not in interfaces:
            continue
        out.append(Neighbor(ip=ip, mac=normalize_mac(mac), interface=dev, state=",".join(sorted(states))))
    return out


def read_neighbors(runner: CommandRunner, interfaces: set[str] | None = None) -> list[Neighbor]:
    return parse_neighbors(check(runner.run(["ip", "-j", "neigh", "show"])).stdout, interfaces)
