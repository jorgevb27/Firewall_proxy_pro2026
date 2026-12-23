import json

from fwpro.agent import cards
from fwpro.agent.runner import CommandResult


class Host:
    """Cards with or without cable; like Linux, carrier is only known while the card is on."""

    def __init__(self):
        self.on = {"admin": True, "cable": False, "empty": False, "broken": False, "docker0": True}
        self.cable = {"admin", "cable", "docker0"}
        self.ran = []

    def run(self, args, *, input=None, timeout=30.0):
        if args[:3] == ["ip", "link", "set"]:
            self.ran.append((args[4], *args[5:]))
            if args[5] in ("up", "down"):
                self.on[args[4]] = args[5] == "up"
            return CommandResult(tuple(args), 0, "", "")
        links = [{"ifname": n, "link_type": "ether", "address": "ff:ff:ff:ff:ff:ff" if n == "broken" else "02:00:00:00:00:01",
                  "flags": (["UP"] if on else []) + (["LOWER_UP"] if on and n in self.cable else []),
                  **({"linkinfo": {"info_kind": "bridge"}} if n == "docker0" else {})} for n, on in self.on.items()]
        links.append({"ifname": "lo", "link_type": "loopback", "flags": ["UP", "LOWER_UP"]})
        return CommandResult(tuple(args), 0, json.dumps(links), "")


def test_states_without_touching_anything():
    h = Host()
    assert cards.card_states(h) == {"admin": "connected", "cable": "off", "empty": "off", "broken": "faulty"}
    assert h.ran == []


def test_detect_finds_the_cable_and_restores_the_rest():
    h = Host()
    assert cards.detect(h, wait_s=0.6) == {"admin": "connected", "cable": "connected", "empty": "no_cable", "broken": "faulty"}
    assert h.on["cable"] and not h.on["empty"]
    assert {r[0] for r in h.ran} == {"cable", "empty"}  # never the card in use, the broken one or Docker's
    assert h.ran.index(("cable", "addrgenmode", "none")) < h.ran.index(("cable", "up"))


def test_api(client, login):
    h = login()
    client.app.state.ctx.agent.detect_interfaces = lambda: [{"name": "enp4s0", "up": True, "state": "connected"}, {"name": "veth1", "up": True}]
    r = client.post("/api/system/interfaces/detect", headers=h)
    assert r.status_code == 200 and r.json() == [{"name": "enp4s0", "up": True, "state": "connected"}]
    assert client.post("/api/system/interfaces/detect", headers=login("viewer", "read_only")).status_code == 403
