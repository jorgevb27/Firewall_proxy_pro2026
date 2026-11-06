"""Integration: the report queries against the real Prometheus and Loki (same versions as
docker-compose.yml), and e-mail delivery through a real SMTP server (Mailpit).

    pytest -m integration tests/integration/test_history_sources.py
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

import httpx
import pytest

from fwpro.core.events import Severity
from fwpro.notifications.channels import Attachment, EmailSender
from fwpro.notifications.format import Message
from fwpro.reports.sources import Loki, Prometheus
from tests.integration.test_kernel import BACKEND, HERE, _docker_ok

pytestmark = pytest.mark.integration
REPO = BACKEND.parent


def _docker(*args: str, check: bool = True) -> str:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=check).stdout.strip()


def _port(name: str, port: int) -> int:
    return int(_docker("port", name, str(port)).splitlines()[0].rsplit(":", 1)[1])


def _wait(url: str, timeout: float = 90) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if httpx.get(url, timeout=2).status_code == 200:
                return
        except httpx.HTTPError:
            pass
        time.sleep(1)
    raise TimeoutError(url)


@pytest.fixture(scope="module")
def stack():
    if not _docker_ok():
        pytest.skip("Docker with a Linux engine is not available")
    subprocess.run(["docker", "build", "-q", "-t", "fwpro-kernel-test", "-f", str(HERE / "Dockerfile.nft"), str(HERE)], check=True)
    tag = uuid.uuid4().hex[:8]
    net = f"fwpro-hist-{tag}"
    names = {k: f"fwpro-{k}-{tag}" for k in ("exporter", "prometheus", "loki", "mailpit")}
    tmp = Path(tempfile.mkdtemp())
    (tmp / "prometheus.yml").write_text(
        "global: {scrape_interval: 1s}\nscrape_configs:\n  - job_name: fwpro\n    static_configs: [{targets: ['exporter:9100']}]\n")
    _docker("network", "create", net)
    try:
        _docker("run", "-d", "--name", names["exporter"], "--network", net, "--network-alias", "exporter",
                "-v", f"{BACKEND}:/src:ro", "fwpro-kernel-test", "python3", "/src/tests/integration/metrics_exporter.py")
        _docker("run", "-d", "--name", names["prometheus"], "--network", net, "-p", "127.0.0.1::9090",
                "-v", f"{tmp / 'prometheus.yml'}:/etc/prometheus/prometheus.yml:ro", "prom/prometheus:v2.55.1")
        _docker("run", "-d", "--name", names["loki"], "--network", net, "-p", "127.0.0.1::3100",
                "-v", f"{REPO / 'deploy' / 'observability' / 'loki.yml'}:/etc/loki/loki.yml:ro",
                "grafana/loki:3.3.2", "-config.file=/etc/loki/loki.yml")
        _docker("run", "-d", "--name", names["mailpit"], "--network", net, "-p", "127.0.0.1::1025", "-p", "127.0.0.1::8025",
                "axllent/mailpit:v1.20.5")
        urls = {
            "prometheus": f"http://127.0.0.1:{_port(names['prometheus'], 9090)}",
            "loki": f"http://127.0.0.1:{_port(names['loki'], 3100)}",
            "smtp_port": _port(names["mailpit"], 1025),
            "mailpit": f"http://127.0.0.1:{_port(names['mailpit'], 8025)}",
        }
        _wait(urls["prometheus"] + "/-/ready")
        _wait(urls["loki"] + "/ready")
        _wait(urls["mailpit"] + "/api/v1/messages")
        yield urls
    finally:
        for n in names.values():
            if _docker("ps", "-a", "-q", "-f", f"name={n}", check=False):
                print(_docker("logs", "--tail", "30", n, check=False))
            _docker("rm", "-f", n, check=False)
        _docker("network", "rm", net, check=False)


def test_prometheus_queries(stack):
    prom = Prometheus(stack["prometheus"])
    time.sleep(25)  # ~25 scrapes of counters growing at a known rate
    end = time.time()
    dev = prom.device_bytes(end - 20, end)
    down = dev["192.168.10.35"]["down"]
    # increase() over 20 s of a counter growing 1 MB/s (extrapolated by Prometheus): ~20 MB
    assert 14e6 < down < 26e6, dev
    assert 0.2 < dev["192.168.10.35"]["up"] / down < 0.3
    wans = prom.wans(end - 20, end)
    assert wans["fibra"]["availability"] == 1.0 and wans["lte"]["availability"] == 0.0
    assert 140e6 < wans["fibra"]["rx_bytes"] < 260e6
    assert wans["fibra"]["latency_ms"] == 12.0 and "latency_ms" not in wans["lte"]  # None is not exported


def test_loki_queries(stack):
    now = time.time()
    records = [
        ("youtube", "allow", {"client_ip": "192.168.10.35", "domain": "www.youtube.com"}, 30),
        ("tiktok", "deny", {"client_ip": "192.168.10.35", "domain": "www.tiktok.com"}, 7),
        ("tiktok", "allow", {"client_ip": "192.168.20.40", "domain": "www.tiktok.com"}, 5),
        ("", "resolved", {"client_ip": "192.168.20.40", "domain": "intranet.local"}, 3),
    ]
    streams = []
    i = 0
    for app, action, fields, n in records:
        values = []
        for _ in range(n):
            i += 1
            ts = now - 120 + i * 0.5
            values.append([str(int(ts * 1e9)), json.dumps({"timestamp": ts, "source": "proxy", "action": action,
                                                           "application": app or None, **fields})])
        streams.append({"stream": {"job": "fwpro-navigation", "source": "proxy", "action": action, "application": app},
                        "values": values})
    r = httpx.post(stack["loki"] + "/loki/api/v1/push", json={"streams": streams}, timeout=10)
    assert r.status_code == 204, r.text
    loki = Loki(stack["loki"])
    start, end = now - 3600, time.time() + 1
    apps = loki.count_by("application", start, end)
    assert apps == {"youtube": 30, "tiktok": 12, "": 3}, apps
    assert loki.count_by("application", start, end, blocked=True) == {"tiktok": 7}
    doms = loki.count_by("domain", start, end, extract=True)
    assert doms["www.youtube.com"] == 30 and doms["www.tiktok.com"] == 12
    assert loki.count_by("application", start, end, ip="192.168.20.40") == {"tiktok": 5, "": 3}
    assert loki.count_by("domain", start, end, extract=True, domain="tiktok") == {"www.tiktok.com": 12}
    # a month-long range is accepted (limits_config.max_query_length in deploy/observability/loki.yml)
    assert loki.count_by("application", end - 31 * 86400, end)["youtube"] == 30


def test_email_through_real_smtp(stack):
    p = {"host": "127.0.0.1", "port": stack["smtp_port"], "security": "none", "username": "", "from_addr": "fw@example.com",
         "to": ["soc@example.com", "noc@example.com"]}
    msg = Message("🚨 POSIBLE RANSOMWARE", "Se detectaron 1.248 modificaciones\nEquipo aislado automáticamente.",
                  Severity.CRITICAL, "ransomware")
    EmailSender(p, None).send(msg, Attachment("reporte.pdf", b"%PDF-1.4 test", "application/pdf"))
    data = httpx.get(stack["mailpit"] + "/api/v1/messages", timeout=5).json()
    m = data["messages"][0]
    assert m["Subject"] == "[Sistema PRO] 🚨 POSIBLE RANSOMWARE"
    assert {t["Address"] for t in m["To"]} == {"soc@example.com", "noc@example.com"} and m["Attachments"] == 1
    full = httpx.get(f"{stack['mailpit']}/api/v1/message/{m['ID']}", timeout=5).json()
    assert "1.248 modificaciones" in full["Text"] and full["Attachments"][0]["FileName"] == "reporte.pdf"
