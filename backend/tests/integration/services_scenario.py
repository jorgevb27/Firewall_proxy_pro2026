"""Runs INSIDE the integration container: phase 2 against real software.

* VLAN sub-interfaces created by apply_links on a dummy trunk
* the phase 2 nftables ruleset (groups, schedules, app sets, redirects) loaded into the kernel
* the real Squid started with the rendered config: allowed request served, denied request
  blocked, and the access log parsed with fwpro's parser (rule attribution via annotate_transaction)
* the real Unbound started with the rendered config: blocked domain -> NXDOMAIN, DoH canary ->
  NXDOMAIN, local record answered, query log parsed.
Exit code 0 = success.
"""

from __future__ import annotations

import http.server
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from ipaddress import IPv4Address

sys.path.insert(0, "/src")

from fwpro.agent.runner import SubprocessRunner  # noqa: E402
from fwpro.dns.unbound import render_unbound  # noqa: E402
from fwpro.firewall.compiler import compile_nftables  # noqa: E402
from fwpro.multiwan.health import dns_probe  # noqa: E402
from fwpro.navigation.parsers import parse_squid_line, parse_unbound_line  # noqa: E402
from fwpro.proxy.squid import render_squid  # noqa: E402
from fwpro.vlan.links import ALIAS, apply_links, compile_links  # noqa: E402
from tests.factories import phase2_overrides, sample_state  # noqa: E402


def sh(*args: str) -> str:
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def expect(cond: bool, msg: str) -> None:
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    if not cond:
        sys.exit(1)


def wait_port(host: str, port: int, proto=socket.SOCK_STREAM, timeout: float = 20) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proto == socket.SOCK_STREAM:
            try:
                socket.create_connection((host, port), 0.5).close()
                return True
            except OSError:
                time.sleep(0.2)
        else:
            return True
    return False


def proxy_get(url: str, src: str, proxy=("192.168.10.1", 3128)) -> int:
    s = socket.socket()
    s.bind((src, 0))
    s.settimeout(10)
    s.connect(proxy)
    host = url.split("/")[2]
    s.sendall(f"GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    status = s.recv(64).split(b"\r\n")[0].decode()
    s.close()
    return int(status.split()[1])


def main() -> None:
    data = phase2_overrides()
    data["proxy"] = {"enabled": True, "https_sni_filter": True, "cache_mem_mb": 16}
    data["dns"] = {**data["dns"], "upstream": []}  # no Internet in the test: blocked/local answers only
    state = sample_state(version=1, **data)

    # ---------------------------------------------------------------- VLANs
    for name in ("trunk0", "wan1", "wan2", "wan3"):
        sh("ip", "link", "add", name, "type", "dummy")
        sh("ip", "link", "set", name, "up")
    changes = apply_links(SubprocessRunner(), compile_links(state))
    detail = sh("ip", "-d", "link", "show", "lan.20")
    expect("vlan protocol 802.1Q id 20" in detail and ALIAS in detail, f"VLAN 20 created on trunk0 ({len(changes)} changes)")
    expect("192.168.30.1/24" in sh("ip", "addr", "show", "lan.30"), "LAN gateway address assigned")
    expect(apply_links(SubprocessRunner(), compile_links(state)) == [], "second run is idempotent")

    # ---------------------------------------------------------------- nftables
    with open("/tmp/p2.nft", "w") as f:
        f.write(compile_nftables(state))
    sh("nft", "-f", "/tmp/p2.nft")
    fwd = sh("nft", "list", "chain", "inet", "fwpro", "user_forward")
    expect("meta hour" in fwd and "@app_telegram" in fwd, "schedule + application rule loaded in the kernel")
    expect("redirect to :3130" in sh("nft", "list", "chain", "inet", "fwpro", "nat_prerouting"), "transparent HTTPS redirect loaded")
    sh("nft", "delete", "table", "inet", "fwpro")  # keep the local test traffic below unfiltered

    # ---------------------------------------------------------------- Squid
    sq = "/tmp/sq"
    os.makedirs(sq, exist_ok=True)
    os.chmod(sq, 0o777)
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30", "-subj", "/CN=test",
       "-keyout", f"{sq}/key.pem", "-out", f"{sq}/crt.pem")
    with open(f"{sq}/ca.pem", "w") as f:
        f.write(open(f"{sq}/key.pem").read() + open(f"{sq}/crt.pem").read())
    os.chmod(f"{sq}/ca.pem", 0o644)
    bundle = render_squid(state, conf_path=f"{sq}/squid.conf", list_dir=sq, cert_path=f"{sq}/ca.pem", access_log=f"{sq}/access.log")
    for path, content in bundle.files.items():
        with open(path, "w") as f:
            f.write(content)
    with open(f"{sq}/squid.conf", "a") as f:  # test-only process settings (pid/cache log outside /run, /var)
        f.write(f"pid_filename {sq}/squid.pid\ncache_log {sq}/cache.log\nshutdown_lifetime 1 seconds\n")
    sh("squid", "-k", "parse", "-f", f"{sq}/squid.conf")

    with open("/etc/hosts", "a") as f:
        f.write("127.0.0.1 allowed.test blocked.test\n")
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 8080), http.server.SimpleHTTPRequestHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    sh("ip", "addr", "add", "192.168.10.21/24", "dev", "lan.10")  # the authorized device PC-VENTAS-01

    proc = subprocess.Popen(["squid", "-N", "-f", f"{sq}/squid.conf"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    expect(wait_port("192.168.10.1", 3128), "squid listening on 3128")
    expect(proxy_get("http://allowed.test:8080/", "192.168.10.21") == 200, "allowed site served through the proxy")
    expect(proxy_get("http://blocked.test:8080/", "192.168.10.21") == 403, "denied site blocked by proxy rule 3")
    expect(proxy_get("http://allowed.test:8080/", "127.0.0.1", ("127.0.0.1", 3128)) == 403, "non-LAN clients refused")
    time.sleep(1.5)
    proc.terminate()
    proc.wait(10)
    raw_log = open(f"{sq}/access.log").read()
    print("access.log:\n" + raw_log.replace("\t", " | "))
    records = [r for r in (parse_squid_line(l) for l in raw_log.splitlines()) if r]
    by_domain = {r.domain: r for r in records if r.client_ip == "192.168.10.21"}
    expect(by_domain.get("blocked.test") is not None and by_domain["blocked.test"].rule == "3", "access log attributes the block to rule 3")
    expect(by_domain.get("allowed.test") is not None and by_domain["allowed.test"].rule == "default", "allowed request attributed to default")
    expect(by_domain["allowed.test"].bytes_received and by_domain["allowed.test"].bytes_received > 0, "byte counts observed")

    # ---------------------------------------------------------------- Unbound
    ub = "/var/lib/unbound/ub"  # where the AppArmor profile of an Ubuntu host lets it read
    os.makedirs(ub, exist_ok=True)
    shutil.chown(ub, "unbound", "unbound")
    for path, content in render_unbound(state, conf_path=f"{ub}/unbound.conf", query_log=f"{ub}/q.log").items():
        with open(path, "w") as f:
            f.write(content.replace("server:\n", f"server:\n    pidfile: \"{ub}/unbound.pid\"\n    chroot: \"\"\n", 1))
    sh("unbound-checkconf", f"{ub}/unbound.conf")
    proc = subprocess.Popen(["unbound", "-d", "-c", f"{ub}/unbound.conf"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    time.sleep(1.5)

    def resolve(name: str):
        try:
            return dns_probe(None, IPv4Address("127.0.0.1"), name, 3.0)
        except ValueError as exc:
            return str(exc)

    expect(resolve("nas.empresa.lan") == [IPv4Address("192.168.20.5")], "local record answered")
    expect(resolve("www.tiktok.com") == "DNS rcode 3", "blocked application domain -> NXDOMAIN")
    expect(resolve("evil.example") == "DNS rcode 3", "domain from blocked list -> NXDOMAIN")
    expect(resolve("use-application-dns.net") == "DNS rcode 3", "Firefox DoH canary -> NXDOMAIN")
    time.sleep(1)
    proc.terminate()
    proc.wait(10)
    queries = [r for r in (parse_unbound_line(l) for l in open(f"{ub}/q.log")) if r]
    expect(any(r.domain == "www.tiktok.com" and r.client_ip == "127.0.0.1" for r in queries), "query log parsed by fwpro")
    print("ALL SERVICE SCENARIOS PASSED")


if __name__ == "__main__":
    main()
