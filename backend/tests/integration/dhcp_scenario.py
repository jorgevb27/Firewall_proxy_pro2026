"""Real dnsmasq + real nftables ruleset + real DHCP clients in network namespaces (run in a container)."""
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, "/src")
from fwpro.dhcp.dnsmasq import DHCP_CONF, LEASES, parse_leases, render_dhcp  # noqa: E402
from fwpro.firewall.compiler import compile_nftables  # noqa: E402
from fwpro.state.models import DesiredState  # noqa: E402
from fwpro.state.validation import collect_errors  # noqa: E402


def sh(cmd, check=True, **kw):
    return subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True, **kw)


def expect(ok, text, detail=""):
    print("PASS" if ok else "FAIL", text, "" if ok else detail, flush=True)
    if not ok:
        sys.exit(1)


state = DesiredState.model_validate({
    "interfaces": [{"name": "wan0", "role": "wan"}, {"name": "lan0", "role": "lan"}],
    "lans": [{"name": "red-interna", "interface": "lan0", "network": "192.168.10.0/24", "gateway": "192.168.10.1"}],
    "wans": [{"id": 1, "name": "internet", "interface": "wan0", "gateway": "10.0.0.1", "address": "10.0.0.2/24"}],
    "devices": [{"mac": "02:00:00:00:00:02", "ip": "192.168.10.50", "hostname": "PC-2", "status": "authorized"},
                {"mac": "02:00:00:00:00:03", "ip": "192.168.10.60", "status": "blocked"}],
    "firewall": {"management_cidrs": ["10.0.0.0/24"]},
    "dhcp": {"enabled": True, "scopes": [{"lan": "red-interna", "start": "192.168.10.100", "end": "192.168.10.110"}]},
})
expect(not collect_errors(state), "state is valid", str(collect_errors(state)))
for ns, dev, ip in (("cli", "lan0", "192.168.10.1/24"), ("inet", "wan0", "10.0.0.2/24")):
    sh(f"ip netns add {ns}; ip link add {dev} type veth peer name eth0 netns {ns}; ip addr add {ip} dev {dev}; ip link set {dev} up")
sh("nft -f -", input=compile_nftables(state))
Path(DHCP_CONF).parent.mkdir(parents=True, exist_ok=True)
Path(LEASES).parent.mkdir(parents=True, exist_ok=True)
Path(DHCP_CONF).write_text(render_dhcp(state)[DHCP_CONF])
r = sh(f"dnsmasq --test --conf-file={DHCP_CONF}", check=False)
expect(r.returncode == 0, "dnsmasq accepts the configuration", r.stderr)
r = sh(f"dnsmasq --conf-file={DHCP_CONF} --pid-file=/run/d.pid", check=False)
expect(r.returncode == 0, "dnsmasq starts", r.stderr)
Path("/tmp/s.sh").write_text('#!/bin/sh\n[ "$1" = bound ] && echo "ip=$ip router=$router dns=$dns lease=$lease"\nexit 0\n')
Path("/tmp/s.sh").chmod(0o755)


def lease(ns, mac):
    sh(f"ip -n {ns} link set eth0 down; ip -n {ns} link set eth0 address {mac}; ip -n {ns} link set eth0 up")
    return sh(f"ip netns exec {ns} udhcpc -i eth0 -n -q -f -t 4 -T 2 -s /tmp/s.sh", check=False).stdout.strip()


a = lease("cli", "02:00:00:00:00:01")
expect("ip=192.168.10.10" in a or "ip=192.168.10.11" in a, "unknown device gets an IP of the range", a)
expect("router=192.168.10.1 dns=1.1.1.1 8.8.8.8 lease=43200" in a, "gateway, DNS and duration are right", a)
b = lease("cli", "02:00:00:00:00:02")
expect("ip=192.168.10.50 " in b, "authorized device gets its reserved IP", b)
expect("ip=" not in lease("cli", "02:00:00:00:00:03"), "blocked device gets nothing")
expect("ip=" not in lease("inet", "02:00:00:00:00:04"), "nothing is served on the WAN")
got = {l["mac"]: l["ip"] for l in parse_leases(Path(LEASES).read_text())}
expect(set(got) == {"02:00:00:00:00:01", "02:00:00:00:00:02"} and got["02:00:00:00:00:02"] == "192.168.10.50", "leases are readable", str(got))
print("ALL DHCP SCENARIOS PASSED")
