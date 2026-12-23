"""Runs INSIDE the integration container (privileged): who can open the panel, with real traffic.

Docker publishes the panel with its own DNAT, which skips the input chain. Three hosts in their own
network namespaces: one on the WAN side, one in the management network and the "container".
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, "/src")

from fwpro.agent.applier import Applier  # noqa: E402
from fwpro.agent.runner import SubprocessRunner  # noqa: E402
from fwpro.agent.store import StateStore  # noqa: E402
from tests.factories import sample_state, sample_state_dict  # noqa: E402


def sh(cmd: str) -> str:
    return subprocess.run(cmd.split(), check=True, capture_output=True, text=True).stdout


def expect(cond: bool, msg: str) -> None:
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    if not cond:
        sys.exit(1)


def host(ns: str, port: str, address: str, gateway: str) -> None:
    """Namespace `ns` wired to the existing or new firewall-side interface `port`."""
    sh(f"ip netns add {ns}")
    sh(f"ip link add {port} type veth peer name eth0 netns {ns}")
    sh(f"ip link set {port} up")
    sh(f"ip -n {ns} addr add {address} dev eth0")
    sh(f"ip -n {ns} link set eth0 up")
    sh(f"ip -n {ns} link set lo up")
    sh(f"ip -n {ns} route add default via {gateway}")


def opens(ns: str, address: str, port: int) -> bool:
    code = f"import socket; socket.create_connection(('{address}', {port}), 2)"
    return subprocess.run(["ip", "netns", "exec", ns, "python3", "-c", code], capture_output=True).returncode == 0


def main() -> None:
    sh("sysctl -qw net.ipv4.ip_forward=1")
    host("outside", "wan1", "203.0.113.50/24", "203.0.113.10")
    host("admin", "lan.10", "192.168.10.9/24", "192.168.10.1")
    for name in ("wan2", "wan3", "lan.20", "lan.30"):
        sh(f"ip link add {name} type dummy")
        sh(f"ip link set {name} up")
    sh("ip addr add 203.0.113.10/24 dev wan1")
    sh("ip addr add 192.168.10.1/24 dev lan.10")
    sh("ip link add br-panel type bridge")
    sh("ip addr add 172.30.0.1/24 dev br-panel")
    sh("ip link set br-panel up")
    host("panel", "vpanel", "172.30.0.2/24", "172.30.0.1")
    sh("ip link set vpanel master br-panel")
    subprocess.run(["nft", "-f", "-"], check=True, text=True, input="""
        table ip docker_like { chain prerouting { type nat hook prerouting priority dstnat; policy accept;
          fib daddr type local tcp dport { 80, 443, 3000, 9443 } dnat to 172.30.0.2
          }
        }
""")
    for port in (80, 443, 3000, 9443):
        subprocess.Popen(["ip", "netns", "exec", "panel", "python3", "-m", "http.server", str(port)],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.Popen(["python3", "-m", "http.server", "3001"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)  # on the host
    time.sleep(2)
    expect(opens("outside", "203.0.113.10", 3001), "control: without the ruleset ntopng is open to the WAN side")
    expect(opens("outside", "203.0.113.10", 443), "control: without the ruleset the panel is open to the WAN side")

    data = sample_state_dict(version=1)
    data["nat_rules"] = [r for r in data["nat_rules"] if r["type"] == "masquerade"]
    data["firewall"] = {**data["firewall"], "management_cidrs": ["192.168.10.0/24"]}
    r = Applier(SubprocessRunner(), StateStore(Path(tempfile.mkdtemp()))).apply(sample_state(**data))
    expect(r.ok, f"applied: {r.error}")
    for port in (443, 80, 3000, 3001):
        expect(not opens("outside", "203.0.113.10", port), f"port {port} is closed from the WAN side")
        expect(opens("admin", "192.168.10.1", port), f"port {port} is open from the management network")
    expect(opens("admin", "203.0.113.10", 443), "the management network may use the other addresses of the firewall too")
    expect(opens("outside", "203.0.113.10", 9443), "other published services are not affected")
    expect('comment "panel: management networks only"' in sh("nft list chain inet fwpro forward"), "the rule is counted and named")
    print("ALL PANEL ACCESS SCENARIOS PASSED", flush=True)


if __name__ == "__main__":
    main()
