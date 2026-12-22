"""Runs INSIDE the integration container: the manual WAN address on a real kernel. It must reach the
card, survive an agent restart, be replaced inside the same network, and disappear when undone."""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, "/src")

from fwpro.agent.applier import Applier  # noqa: E402
from fwpro.agent.runner import SubprocessRunner  # noqa: E402
from fwpro.agent.store import StateStore  # noqa: E402
from fwpro.state.models import DesiredState  # noqa: E402
from tests.integration.kernel_scenario import expect, sh  # noqa: E402


def state(version: int, address: str) -> DesiredState:
    return DesiredState.model_validate({
        "version": version,
        "interfaces": [{"name": "wan1", "role": "wan"}, {"name": "lan1", "role": "lan"}],
        "lans": [{"name": "interna", "interface": "lan1", "network": "192.168.50.0/24", "gateway": "192.168.50.1"}],
        "wans": [{"id": 1, "name": "internet", "interface": "wan1", "gateway": "192.168.100.1", "address": address, "manage_address": True}],
        "firewall": {"management_cidrs": ["172.35.8.0/23"]},
    })


def addrs(dev: str) -> list[str]:
    return [line.split()[3] for line in sh("ip", "-4", "-o", "addr", "show", "dev", dev).splitlines()]


def main() -> None:
    for name in ("admin0", "wan1", "lan1"):
        sh("ip", "link", "add", name, "type", "dummy")
    sh("ip", "link", "set", "admin0", "up")  # wan1 stays down, like the real card
    sh("ip", "addr", "add", "172.35.8.254/23", "dev", "admin0")
    sh("ip", "route", "replace", "default", "via", "172.35.8.1", "dev", "admin0")
    before = sh("ip", "route", "show", "default")

    store = StateStore(Path(tempfile.mkdtemp()))
    applier = Applier(SubprocessRunner(), store)
    r = applier.apply(state(1, "192.168.100.2/24"))
    expect(r.ok, f"applied on a card that was down: {r.error}")
    expect(addrs("wan1") == ["192.168.100.2/24"], "manual address on the card")
    expect("192.168.100.1 dev wan1" in sh("ip", "route", "show", "default"), "Internet leaves through the new WAN")

    sh("ip", "addr", "flush", "dev", "wan1")  # what a reboot does
    sh("ip", "link", "set", "wan1", "down")
    r = Applier(SubprocessRunner(), store).apply(store.current(), force=True)  # AgentService.boot
    expect(r.ok and addrs("wan1") == ["192.168.100.2/24"], f"address back after a reboot: {r.error}")

    r = applier.apply(state(2, "192.168.100.3/24"))
    expect(r.ok and addrs("wan1") == ["192.168.100.3/24"], f"changed inside the same network: {addrs('wan1')} {r.error}")
    expect("192.168.100.1 dev wan1" in sh("ip", "route", "show", "default"), "default route kept after the change")
    r = applier.rollback()
    expect(r.ok and addrs("wan1") == ["192.168.100.2/24"], f"rollback restores the previous address: {r.error}")

    applier = Applier(SubprocessRunner(), StateStore(Path(tempfile.mkdtemp())))  # a fresh installation
    sh("nft", "delete", "table", "inet", "fwpro")
    sh("ip", "addr", "flush", "dev", "wan1")
    sh("ip", "route", "replace", "default", "via", "172.35.8.1", "dev", "admin0")
    r = applier.apply(state(1, "192.168.100.2/24"))
    r2 = applier.rollback()  # first configuration not confirmed
    expect(r.ok and r2.ok and addrs("wan1") == [], f"unconfirmed first configuration removed: {r2.error}")
    expect(sh("ip", "route", "show", "default") == before, "original default route restored")
    expect(addrs("admin0") == ["172.35.8.254/23"], "administration address untouched")
    print("ALL WAN ADDRESS SCENARIOS PASSED")


if __name__ == "__main__":
    main()
