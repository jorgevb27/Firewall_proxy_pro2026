"""Runs INSIDE the integration container (privileged: needs network namespaces).

A client namespace is wired to the gateway with a veth pair acting as LAN interface lan.10. The
real fwpro ruleset is loaded, the client generates traffic, and the real MetricsCollector reads
the kernel: per-device counters from the nft accounting sets, conntrack entries, interface
counters and /proc. Exit code 0 = success.
"""

from __future__ import annotations

import http.server
import socket
import subprocess
import sys
import threading
import time

sys.path.insert(0, "/src")

from fwpro.agent.runner import SubprocessRunner  # noqa: E402
from fwpro.firewall.compiler import compile_nftables  # noqa: E402
from fwpro.monitoring.collector import MetricsCollector  # noqa: E402
from tests.factories import sample_state, sample_state_dict  # noqa: E402


def sh(*args: str) -> str:
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def expect(cond: bool, msg: str) -> None:
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    if not cond:
        sys.exit(1)


def main() -> None:
    sh("ip", "netns", "add", "client")
    sh("ip", "link", "add", "lan.10", "type", "veth", "peer", "name", "c0")
    sh("ip", "link", "set", "c0", "netns", "client")
    sh("ip", "addr", "add", "192.168.10.1/24", "dev", "lan.10")
    sh("ip", "link", "set", "lan.10", "up")
    for cmd in (["ip", "addr", "add", "192.168.10.21/24", "dev", "c0"], ["ip", "link", "set", "c0", "up"],
                ["ip", "link", "set", "lo", "up"]):
        sh("ip", "netns", "exec", "client", *cmd)
    for name in ("wan1", "wan2", "wan3", "lan.20", "lan.30"):
        sh("ip", "link", "add", name, "type", "dummy")
        sh("ip", "link", "set", name, "up")

    data = sample_state_dict()
    data["firewall"] = {**data["firewall"], "management_cidrs": ["192.168.10.0/24"], "management_ports": [22, 8080, 9100, 9101]}
    data["monitoring"] = {"conntrack_interval_s": 5}
    state = sample_state(**data)
    with open("/tmp/m.nft", "w") as f:
        f.write(compile_nftables(state))
    sh("nft", "-f", "/tmp/m.nft")

    server = http.server.ThreadingHTTPServer(("192.168.10.1", 8080), http.server.SimpleHTTPRequestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    events: list = []
    col = MetricsCollector(SubprocessRunner(), lambda: state, lambda: [], lambda: [],
                           lambda t, text, sev, **m: events.append(t))
    col.sample()

    sh("ip", "netns", "exec", "client", "ping", "-c", "10", "-i", "0.2", "-s", "1400", "192.168.10.1")
    # one long-lived TCP connection so conntrack holds an entry for the device
    holder = subprocess.Popen(["ip", "netns", "exec", "client", "python3", "-c",
                               "import socket,time; s=socket.create_connection(('192.168.10.1',8080)); time.sleep(30)"])
    sh("ip", "netns", "exec", "client", "python3", "-c",
       "import urllib.request; [urllib.request.urlopen('http://192.168.10.1:8080/').read() for _ in range(5)]")
    time.sleep(5.5)  # conntrack is re-read every conntrack_interval_s (5 s here)
    snap = col.sample()

    dev = col.device("192.168.10.21")
    expect(dev is not None, "device seen in the accounting sets")
    expect(dev["up_bytes"] > 14_000 and dev["down_bytes"] > 14_000, f"real byte counters (up {dev['up_bytes']}, down {dev['down_bytes']})")
    expect(dev["online"], "device online from observed traffic")
    expect(dev["down_bps"] > 0 and dev["up_bps"] > 0, "per-device rates computed")
    expect(dev["connections"] >= 1, f"conntrack entries attributed to the device ({dev['connections']})")
    expect(any(d["dport"] == 8080 for d in dev["top_destinations"]), "top destinations from conntrack")
    lan = snap.interfaces["lan.10"]
    expect(lan["rx_bps"] and lan["rx_bps"] > 0, "interface rate from kernel counters")
    expect(snap.system["memory_pct"] is not None and snap.system["cpu_pct"] is not None, "system metrics from /proc")
    expect(snap.services["firewall"] is True, "firewall table reported active")
    expect(snap.connections["total"] >= 1, "connection total")
    holder.kill()

    # ------------------------------------------------------------- bandwidth limits (tc HTB + IFB)
    from fwpro.shaping.tc import apply_shaping, compile_shaping, verify_shaping

    data["devices"][0].update({"down_kbps": 1000, "up_kbps": 500})  # 192.168.10.21
    limited = sample_state(**data)
    plan = compile_shaping(limited)
    apply_shaping(SubprocessRunner(), plan)
    verify_shaping(SubprocessRunner(), plan)
    down = measure("download")
    up = measure("upload")
    expect(700 < down < 1150, f"download shaped to ~1000 kbit/s (measured {down:.0f})")
    expect(350 < up < 600, f"upload shaped to ~500 kbit/s (measured {up:.0f})")
    apply_shaping(SubprocessRunner(), compile_shaping(sample_state(**{**data, "devices": sample_state_dict()["devices"]})))
    expect("7f0:" not in sh("tc", "qdisc", "show", "dev", "lan.10"), "limit removed when the device has none")
    expect("fwifb" not in sh("ip", "link", "show"), "fwpro IFB device removed")
    print("ALL MONITORING SCENARIOS PASSED")


def measure(direction: str, seconds: float = 4.0) -> float:
    """kbit/s for a bulk TCP transfer between the gateway (192.168.10.1) and the client namespace."""
    port = 9100 if direction == "download" else 9101
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("192.168.10.1", port))
    srv.listen(1)
    srv.settimeout(20)
    result: dict = {}

    def gateway_side():
        conn, _ = srv.accept()
        start, n = time.time(), 0
        if direction == "download":
            chunk = b"x" * 16384
            while time.time() - start < seconds:
                conn.sendall(chunk)
        else:
            while True:
                b = conn.recv(65536)
                if not b:
                    break
                n += len(b)
            result["kbps"] = n * 8 / (time.time() - start) / 1000
        conn.close()

    t = threading.Thread(target=gateway_side)
    t.start()
    if direction == "download":
        code = ("import socket,time\ns=socket.create_connection(('192.168.10.1',%d));n=0;t=time.time()\n"
                "while True:\n b=s.recv(65536)\n if not b: break\n n+=len(b)\nprint(n*8/(time.time()-t)/1000)") % port
    else:
        code = ("import socket,time\ns=socket.create_connection(('192.168.10.1',%d));t=time.time();c=b'x'*16384\n"
                "while time.time()-t<%f: s.sendall(c)\ns.close()") % (port, seconds)
    out = subprocess.run(["ip", "netns", "exec", "client", "python3", "-c", code], capture_output=True, text=True, timeout=60)
    t.join(30)
    srv.close()
    return float(out.stdout.strip()) if direction == "download" else result.get("kbps", 0.0)


if __name__ == "__main__":
    main()
