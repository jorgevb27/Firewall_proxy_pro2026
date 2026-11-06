"""Control-plane load test against a real PostgreSQL (phase 8).

    FWPRO_BENCH_DATABASE_URL=postgresql+psycopg://... python -m tests.load.bench_api [events]

Seeds 300 devices and N events (default 500k) spread over 30 days, then measures:
  - event ingestion (agent log -> PostgreSQL -> notifier) in events/s
  - report generation (daily, monthly) time
  - HTTP latency (p50/p95/p99) of the dashboard endpoints with 25 concurrent clients
The database is DROPPED and recreated: use a disposable one.
"""

from __future__ import annotations

import asyncio
import json
import os
import random
import statistics
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

import httpx
import uvicorn
from pydantic import SecretStr
from sqlalchemy import insert

from fwpro.api.app import create_app
from fwpro.core.config import Settings
from fwpro.core.events import Event, Severity
from fwpro.database.models import Base, Device, EventRow, User
from fwpro.database.session import make_engine, make_session_factory
from fwpro.monitoring.events import sync_agent_events
from fwpro.reports.builder import Sources
from fwpro.reports.models import ReportSpec
from fwpro.reports.service import generate
from fwpro.security.passwords import hash_password
from tests.fakes import FakeAgentClient

PASSWORD = "bench-password-123"
TYPES = [("ids.alert", "warning", 50), ("ids.alert", "high", 10), ("security.port_scan", "warning", 5),
         ("file.suspicious", "warning", 3), ("file.malware", "critical", 1), ("wan.down", "high", 1),
         ("device.unknown", "warning", 2), ("config.applied", "info", 5), ("system.cpu_high", "warning", 3)]


def seed(factory, n_events: int) -> None:  # noqa: ANN001
    rnd = random.Random(7)
    with factory() as s:
        s.add(User(username="bench", role="superadmin", password_hash=hash_password(PASSWORD)))
        for i in range(300):
            s.add(Device(mac=f"02:00:00:00:{i // 256:02x}:{i % 256:02x}", ip=f"10.0.{i // 250}.{10 + i % 250}",
                         hostname=f"PC-{i:03d}", user_name=f"user{i % 120}", vlan_id=10 + i % 6, status="authorized"))
        s.commit()
    weights = [w for *_, w in TYPES]
    now = datetime.now(timezone.utc)
    engine = factory.kw["bind"]
    batch = []
    for i in range(n_events):
        t, sev, _ = rnd.choices(TYPES, weights)[0]
        ip = f"10.0.{rnd.randrange(2)}.{10 + rnd.randrange(150)}"
        sid = 2_000_000 + rnd.randrange(400)
        batch.append({"id": f"{i:032x}", "type": t, "severity": sev, "source": "bench", "ip": ip,
                      "timestamp": now - timedelta(seconds=rnd.uniform(0, 30 * 86400)),
                      "description": f"ET BENCH signature {sid} (detectado)", "status": "new",
                      "metadata": {"sid": sid, "ip": ip, "category": "bench", "ids_action": "allowed"}})
        if len(batch) == 20_000:
            with engine.begin() as c:
                c.execute(insert(EventRow), batch)
            batch = []
    if batch:
        with engine.begin() as c:
            c.execute(insert(EventRow), batch)


class _Agent(FakeAgentClient):
    def __init__(self, records):  # noqa: ANN001
        super().__init__()
        self._records = records

    def security_status(self) -> dict:
        return {"dynamic": {"isolated": [], "blocked": []}}

    def events(self, after: int = 0) -> list[dict]:
        return [r for r in self._records if r["seq"] > after][:5000]


def bench_ingestion(app, factory, n: int = 20_000) -> dict:  # noqa: ANN001
    records = [{"seq": i + 1, "event": Event(type="ids.alert", severity=Severity.WARNING, source="agent",
                                             description=f"ET BENCH ingest {i % 50} (detectado)",
                                             metadata={"ip": f"10.0.0.{10 + i % 100}", "sid": 2_100_000 + i % 50}).model_dump(mode="json")}
               for i in range(n)]
    agent = _Agent(records)
    ctx = app.state.ctx
    from fwpro.api.app import _on_agent_event

    t = time.perf_counter()
    done = 0
    while done < n:
        with factory() as s:
            got = sync_agent_events(s, agent, on_event=lambda e: _on_agent_event(ctx, e))
        if not got:
            break
        done += got
    dt = time.perf_counter() - t
    return {"test": "ingestion", "events": done, "seconds": round(dt, 2), "events_per_s": round(done / dt)}


def bench_reports(factory) -> list[dict]:  # noqa: ANN001
    out = []
    now = datetime.now(timezone.utc)
    specs = {"daily": ReportSpec(period="daily"), "weekly": ReportSpec(period="weekly"),
             "30 days": ReportSpec(period="custom", date_from=now - timedelta(days=30), date_to=now)}
    for period, spec in specs.items():
        with factory() as s:
            t = time.perf_counter()
            row = generate(s, spec, Sources(), "bench")
            dt = time.perf_counter() - t
            out.append({"test": "report", "period": period, "events": row.data["events_considered"], "seconds": round(dt, 2)})
            s.rollback()
    return out


async def bench_http(base: str, clients: int = 25, per_client: int = 40) -> list[dict]:
    async with httpx.AsyncClient(base_url=base, timeout=30) as c:
        tok = (await c.post("/api/auth/login", json={"username": "bench", "password": PASSWORD})).json()["access_token"]
    h = {"Authorization": f"Bearer {tok}"}
    endpoints = ["/api/monitoring/overview", "/api/devices", "/api/events?limit=100", "/api/security/overview",
                 "/api/security/incidents?limit=200", "/api/security/stats?days=30"]
    lat: dict[str, list[float]] = {e: [] for e in endpoints}
    errors = 0

    async def worker(i: int) -> None:
        nonlocal errors
        async with httpx.AsyncClient(base_url=base, timeout=60, headers=h) as c:
            for k in range(per_client):
                ep = endpoints[(i + k) % len(endpoints)]
                t = time.perf_counter()
                r = await c.get(ep)
                lat[ep].append((time.perf_counter() - t) * 1000)
                errors += r.status_code != 200

    t0 = time.perf_counter()
    await asyncio.gather(*(worker(i) for i in range(clients)))
    total = time.perf_counter() - t0
    out = []
    for ep, v in lat.items():
        v.sort()
        out.append({"test": "http", "endpoint": ep, "n": len(v), "p50_ms": round(statistics.median(v)),
                    "p95_ms": round(v[int(len(v) * 0.95) - 1]), "p99_ms": round(v[int(len(v) * 0.99) - 1])})
    out.append({"test": "http_total", "clients": clients, "requests": clients * per_client, "seconds": round(total, 2),
                "req_per_s": round(clients * per_client / total), "errors": errors})
    return out


def main() -> None:
    url = os.environ["FWPRO_BENCH_DATABASE_URL"]
    n = int(sys.argv[1]) if len(sys.argv) > 1 else 500_000
    engine = make_engine(url)
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    factory = make_session_factory(engine)
    t = time.perf_counter()
    seed(factory, n)
    print(json.dumps({"test": "seed", "events": n, "seconds": round(time.perf_counter() - t, 1)}), flush=True)
    settings = Settings(database_url=url, jwt_secret=SecretStr("b" * 48), agent_event_poll_s=0, monitor_poll_s=0, notify_tick_s=0,
                        rate_limit_per_minute=0, auth_rate_limit_per_minute=0)
    app = create_app(settings, factory, _Agent([]))
    for r in bench_reports(factory):
        print(json.dumps(r), flush=True)
    print(json.dumps(bench_ingestion(app, factory)), flush=True)
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=8765, log_level="warning", workers=1))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.1)
    for r in asyncio.run(bench_http("http://127.0.0.1:8765")):
        print(json.dumps(r), flush=True)
    server.should_exit = True


if __name__ == "__main__":
    main()
