"""Physical network cards and their real state, for the lists of the dashboard.

A card nobody configured is administratively down, and then the kernel cannot tell whether it has a
cable. `detect` powers those cards on for a moment to find out. They get no address, IPv4 or IPv6.
"""

from __future__ import annotations

import json
import threading
import time

from fwpro.agent.runner import CommandRunner

INVALID_MACS = ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00")
_lock = threading.Lock()


def _physical(runner: CommandRunner) -> list[dict]:
    res = runner.run(["ip", "-j", "-d", "link", "show"])
    links = json.loads(res.stdout or "[]") if res.ok else []
    return [link for link in links if link.get("link_type") == "ether" and not (link.get("linkinfo") or {}).get("info_kind")]


def _state(link: dict) -> str:
    flags = link.get("flags", [])
    if link.get("address") in INVALID_MACS:
        return "faulty"  # the card does not even know its own address: broken or badly seated
    if "UP" not in flags:
        return "off"
    return "connected" if "LOWER_UP" in flags else "no_cable"


def card_states(runner: CommandRunner) -> dict[str, str]:
    return {link["ifname"]: _state(link) for link in _physical(runner)}


def detect(runner: CommandRunner, *, wait_s: float = 6.0) -> dict[str, str]:
    """State of every card, powering on the ones that are off. Those with a cable stay on, so the
    lists keep showing them as connected; the others go back to off."""
    with _lock:
        off = [name for name, state in card_states(runner).items() if state == "off"]
        for name in off:
            runner.run(["ip", "link", "set", "dev", name, "addrgenmode", "none"])  # no IPv6 address on an unconfigured card
            runner.run(["ip", "link", "set", "dev", name, "up"])
        deadline = time.monotonic() + wait_s  # gigabit negotiation takes about 3 s
        states = card_states(runner)
        while off and time.monotonic() < deadline and any(states.get(n) == "no_cable" for n in off):
            time.sleep(0.5)
            states = card_states(runner)
        for name in off:
            if states.get(name) == "no_cable":
                runner.run(["ip", "link", "set", "dev", name, "down"])
                runner.run(["ip", "link", "set", "dev", name, "addrgenmode", "eui64"])
        return states
