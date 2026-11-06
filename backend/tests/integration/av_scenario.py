"""Runs INSIDE the integration container (privileged: network namespaces). Phase 5 with real software.

1. Real clamd (with a local EICAR signature: no 200 MB signature download in tests).
2. Secure File Gateway: real Squid sends downloads to fwpro's ICAP service; EICAR is blocked with the
   block page and quarantined, a clean file is delivered.
3. SMB between two namespaces through the gateway, real Samba + real Suricata (IDS):
   a simulated ransomware renames files to .locked and drops a ransom note -> fwpro's SMB monitor
   raises security.ransomware_suspected and the device is isolated; an EICAR file copied over SMB is
   extracted by Suricata (filestore) and detected by ClamAV.
Exit code 0 = success.
"""

from __future__ import annotations

import http.server
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, "/src")

from fwpro.agent.runner import SubprocessRunner  # noqa: E402
from fwpro.antivirus.engine import ClamAVEngine, Scanner, Verdict  # noqa: E402
from fwpro.firewall.compiler import compile_nftables  # noqa: E402
from fwpro.ids.suricata import render_suricata  # noqa: E402
from fwpro.ips.dynamic import DynamicSets  # noqa: E402
from fwpro.ips.engine import SecurityEngine  # noqa: E402
from fwpro.proxy.squid import render_squid  # noqa: E402
from fwpro.quarantine.store import QuarantineStore  # noqa: E402
from fwpro.ransomware.smb import SmbMonitor  # noqa: E402
from fwpro.secure_file_gateway.gateway import FileGateway  # noqa: E402
from fwpro.secure_file_gateway.icap import IcapServer, serve_in_thread  # noqa: E402
from tests.factories import sample_state, sample_state_dict  # noqa: E402

EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def sh(*args: str, check=True, input=None) -> str:
    return subprocess.run(args, check=check, capture_output=True, text=True, input=input).stdout


def expect(cond: bool, msg: str) -> None:
    print(("PASS " if cond else "FAIL ") + msg, flush=True)
    if not cond:
        for f in ("/var/log/suricata/suricata.log", "/tmp/sq/cache.log"):
            if os.path.exists(f):
                print(f"--- {f}\n" + open(f).read()[-1500:])
        sys.exit(1)


def wait_for(fn, timeout=60, step=0.5):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if fn():
            return True
        time.sleep(step)
    return False


def netns(name, iface, gw_ip, ip):
    sh("ip", "netns", "add", name)
    sh("ip", "link", "add", iface, "type", "veth", "peer", "name", f"{name}0")
    sh("ip", "link", "set", f"{name}0", "netns", name)
    sh("ip", "addr", "add", f"{gw_ip}/24", "dev", iface)
    sh("ip", "link", "set", iface, "up")
    for cmd in (["ip", "addr", "add", f"{ip}/24", "dev", f"{name}0"], ["ip", "link", "set", f"{name}0", "up"],
                ["ip", "link", "set", "lo", "up"], ["ip", "route", "add", "default", "via", gw_ip]):
        sh("ip", "netns", "exec", name, *cmd)


def start_clamd() -> ClamAVEngine:
    os.makedirs("/tmp/clamdb", exist_ok=True)
    Path("/tmp/clamdb/fwpro-test.ndb").write_text(f"Eicar-Test-Signature:0:0:{EICAR.hex()}\n")
    Path("/tmp/clamd.conf").write_text(
        "LocalSocket /tmp/clamd.sock\nDatabaseDirectory /tmp/clamdb\nForeground yes\nUser root\n"
        "StreamMaxLength 100M\nLogFile /tmp/clamd.log\n")
    subprocess.Popen(["clamd", "-c", "/tmp/clamd.conf"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    eng = ClamAVEngine("/tmp/clamd.sock")
    expect(wait_for(eng.ping, 90), "real clamd answers PING")
    return eng


def proxy_get(url: str, src="192.168.10.21", proxy=("192.168.10.1", 3128)) -> tuple[int, bytes]:
    s = socket.socket()
    s.bind((src, 0))
    s.settimeout(15)
    s.connect(proxy)
    host = url.split("/")[2]
    s.sendall(f"GET {url} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
    data = b""
    while chunk := s.recv(65536):
        data += chunk
    s.close()
    return int(data.split(b" ", 2)[1]), data


def main() -> None:
    eng = start_clamd()
    sig = eng.scan_bytes(EICAR).signature or ""
    # ClamAV appends ".UNOFFICIAL" to signatures loaded from local databases
    expect(sig.startswith("Eicar-Test-Signature"), f"clamd detects EICAR over INSTREAM ({sig})")
    expect(eng.scan_bytes(b"perfectly normal file").verdict == Verdict.CLEAN, "clamd passes a clean file")
    expect(eng.info()["available"], "clamd VERSION parsed")

    netns("client", "lan.10", "192.168.10.1", "192.168.10.21")
    netns("server", "lan.20", "192.168.20.1", "192.168.20.10")
    for name in ("wan1", "wan2", "wan3", "lan.30"):
        sh("ip", "link", "add", name, "type", "dummy")
        sh("ip", "link", "set", name, "up")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("1")

    base = sample_state_dict()
    rules = base["firewall_rules"] + [{"id": 30, "chain": "forward", "in_interface": "lan.10", "out_interface": "lan.20",
                                       "protocol": "tcp", "dst_ports": ["139"], "action": "accept"}]
    state = sample_state(**{**base, "firewall_rules": rules,
                            "proxy": {"enabled": True, "https_sni_filter": False, "cache_mem_mb": 16},
                            "antivirus": {"enabled": True, "clamd_socket": "/tmp/clamd.sock"},
                            "security": {"ids_mode": "ids", "ids_interfaces": ["lan.10"], "alert_dedup_minutes": 1,
                                         "response": [{"min_severity": "critical", "actions": ["isolate_device"], "ttl_minutes": 10}]}})
    events: list = []
    emit = lambda t, text, sev, **m: events.append((t, sev.value, text, m))  # noqa: E731
    runner = SubprocessRunner()
    dyn = DynamicSets(runner, Path("/tmp/dyn.json"))
    engine = SecurityEngine(runner, lambda: state, dyn, emit, Path("/tmp/rules.json"))
    quarantine = QuarantineStore(Path("/tmp/quarantine"))
    gateway = FileGateway(Scanner([eng], lambda: state.antivirus, quarantine.allowlist), quarantine, lambda: state, emit,
                          engine.respond, Path("/tmp/scans.jsonl"))

    # ------------------------------------------------------------------ 2. web downloads through Squid + ICAP
    icap = IcapServer(("127.0.0.1", 1344), gateway.icap_decide, gateway.max_body)
    serve_in_thread(icap)
    www = Path("/tmp/www")
    www.mkdir(exist_ok=True)
    (www / "eicar.com").write_bytes(EICAR)
    (www / "informe.txt").write_text("informe trimestral\n" * 50)

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **k):
            super().__init__(*a, directory=str(www), **k)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 8080), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    with open("/etc/hosts", "a") as f:
        f.write("127.0.0.1 descargas.test\n")
    sh("ip", "addr", "add", "192.168.10.50/24", "dev", "lan.10")  # local LAN source for proxy requests
    sq = Path("/tmp/sq")
    sq.mkdir(exist_ok=True)
    os.chmod(sq, 0o777)
    for path, content in render_squid(state, conf_path=f"{sq}/squid.conf", list_dir=str(sq), access_log=f"{sq}/access.log").files.items():
        Path(path).write_text(content)
    with open(sq / "squid.conf", "a") as f:
        f.write(f"pid_filename {sq}/squid.pid\ncache_log {sq}/cache.log\nshutdown_lifetime 1 seconds\n")
    sh("squid", "-k", "parse", "-f", f"{sq}/squid.conf")
    squid = subprocess.Popen(["squid", "-N", "-f", f"{sq}/squid.conf"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def squid_up():
        try:
            socket.create_connection(("192.168.10.1", 3128), 0.5).close()
            return True
        except OSError:
            return False

    expect(wait_for(squid_up, 30), "squid listening")
    time.sleep(1)
    code, body = proxy_get("http://descargas.test:8080/informe.txt", src="192.168.10.50")
    expect(code == 200 and b"informe trimestral" in body, "clean download delivered through ICAP")
    code, body = proxy_get("http://descargas.test:8080/eicar.com", src="192.168.10.50")
    expect(code == 403 and b"Descarga bloqueada" in body, "EICAR download blocked with the block page")
    q = quarantine.list()
    expect(len(q) == 1 and q[0]["filename"] == "eicar.com" and q[0]["signature"].startswith("Eicar-Test-Signature"),
           "EICAR stored in quarantine with its metadata")
    expect(any(e[0] == "file.malware" and e[3]["source"] == "web" for e in events), "file.malware event emitted")
    squid.terminate()
    squid.wait(15)

    # ------------------------------------------------------------------ 3. SMB: ransomware + LAN file scanning
    nft_state = sample_state(**{**base, "firewall_rules": rules + [
        {"id": 31, "chain": "forward", "in_interface": "lan.10", "out_interface": "lan.20", "protocol": "tcp", "dst_ports": ["445"], "action": "accept"}],
        "security": state.security.model_dump(mode="json"), "antivirus": state.antivirus.model_dump(mode="json")})
    Path("/tmp/av.nft").write_text(compile_nftables(nft_state))
    sh("nft", "-f", "/tmp/av.nft")
    share = Path("/srv/share")
    share.mkdir(parents=True, exist_ok=True)
    os.chmod(share, 0o777)
    for i in range(6):
        (share / f"factura{i}.xlsx").write_text("datos contables " * 20)
    Path("/tmp/smb.conf").write_text(
        "[global]\nserver role = standalone server\nmap to guest = Bad User\nsmb encrypt = off\nserver signing = disabled\n"
        "pid directory = /tmp/smbpid\nlock directory = /tmp/smblock\nstate directory = /tmp/smbstate\n"
        "cache directory = /tmp/smbcache\nprivate dir = /tmp/smbpriv\nlog file = /tmp/smb.log\ndisable netbios = yes\n"
        "[contabilidad]\npath = /srv/share\nguest ok = yes\nread only = no\nforce user = root\n")
    for d in ("smbpid", "smblock", "smbstate", "smbcache", "smbpriv"):
        os.makedirs(f"/tmp/{d}", exist_ok=True)
    smbd = subprocess.Popen(["ip", "netns", "exec", "server", "smbd", "--foreground", "--no-process-group", "-s", "/tmp/smb.conf"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def smb_up():
        r = subprocess.run(["ip", "netns", "exec", "client", "smbclient", "-N", "-L", "//192.168.20.10", "-m", "SMB3"],
                           capture_output=True, text=True)
        return r.returncode == 0

    expect(wait_for(smb_up, 30), "samba share reachable from the client through the gateway")

    for path, content in render_suricata(nft_state).items():
        if "systemd" in path:
            continue
        os.makedirs(os.path.dirname(path), exist_ok=True)
        Path(path).write_text(content)
    os.makedirs("/var/lib/suricata/rules", exist_ok=True)
    open("/var/lib/suricata/rules/suricata.rules", "a").close()
    os.makedirs("/var/lib/suricata/filestore", exist_ok=True)
    for f in ("/var/log/suricata/eve.json", "/var/log/suricata/suricata.log"):
        if os.path.exists(f):
            os.remove(f)
    suri = subprocess.Popen(["suricata", "-c", "/etc/suricata/fwpro/suricata.yaml", "-l", "/var/log/suricata", "--af-packet"],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    expect(wait_for(lambda: os.path.exists("/var/log/suricata/suricata.log")
                    and "engine started" in open("/var/log/suricata/suricata.log").read().lower(), 60), "suricata started")

    smb = SmbMonitor(lambda: nft_state.ransomware)

    def on_smb(rec, st):
        finding = smb.observe(rec)
        if finding:
            actions = engine.respond(st, "critical", finding.ip, None, "posible ransomware")
            emit("security.ransomware_suspected", "; ".join(finding.reasons), type("S", (), {"value": "critical"})(),
                 ip=finding.ip, response=actions)

    engine.handlers = {"smb": on_smb, "fileinfo": lambda rec, st: gateway.on_fileinfo(rec, lambda ip: ip.startswith("192.168."))}
    engine._state = lambda: nft_state
    engine.poll()

    (Path("/tmp/eicar_lan.com")).write_bytes(EICAR)
    commands = "put /tmp/eicar_lan.com nomina.com; " + "; ".join(f"rename factura{i}.xlsx factura{i}.xlsx.locked" for i in range(6)) \
        + "; put /etc/hostname README_DECRYPT.txt"
    out = subprocess.run(["ip", "netns", "exec", "client", "smbclient", "-N", "//192.168.20.10/contabilidad", "-m", "SMB3", "-c", commands],
                         capture_output=True, text=True)
    expect(out.returncode == 0, f"simulated ransomware ran on the share ({out.stderr.strip()[:120]})")
    expect(len(list(share.glob("*.locked"))) == 6, "files renamed to .locked on the server")

    found = wait_for(lambda: (engine.poll() or True) and any(e[0] == "security.ransomware_suspected" for e in events), 30)
    ransom = next((e for e in events if e[0] == "security.ransomware_suspected"), None)
    expect(found, f"ransomware detected from Suricata SMB records: {ransom[2] if ransom else None}")
    expect("isolated" in ransom[3]["response"], "device isolated automatically")
    expect("192.168.10.21" in sh("nft", "list", "set", "inet", "fwpro", "dyn_quarantine"), "client in the kernel quarantine set")
    lan_hit = wait_for(lambda: (engine.poll() or True) and any(e[0] == "file.malware" and e[3]["source"] == "lan" for e in events), 30)
    if not lan_hit:
        import collections
        import json as _j

        recs = [_j.loads(l) for l in open("/var/log/suricata/eve.json") if l.strip()]
        print("event types:", collections.Counter(r.get("event_type") for r in recs))
        for r in recs:
            if r.get("event_type") == "fileinfo":
                print("fileinfo:", _j.dumps(r.get("fileinfo"))[:400], r.get("app_proto"))
        print("filestore:", [str(p) for p in Path("/var/lib/suricata/filestore").rglob("*") if p.is_file()][:10])
        print("scans:", [(s["filename"], s["verdict"]) for s in gateway.recent][-5:])
    expect(lan_hit, "EICAR copied over SMB extracted by Suricata and detected by ClamAV")
    suri.terminate()
    smbd.terminate()
    print("ALL ANTIVIRUS SCENARIOS PASSED")


if __name__ == "__main__":
    main()
