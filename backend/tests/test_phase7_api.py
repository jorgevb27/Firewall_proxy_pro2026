import io
import json

import httpx
from pypdf import PdfReader

from fwpro.core.events import Event, Severity
from fwpro.database.models import AuditLog, NotificationChannelRow
from fwpro.monitoring.events import sync_agent_events

TOKEN = "123456:" + "Z" * 35


def telegram(**kw):
    return {"name": "SOC", "kind": "telegram", "params": {"chat_id": "-1001"}, "secret": TOKEN, **kw}


def test_channel_crud_never_returns_the_secret(client, login, session_factory):
    h = login()
    assert client.post("/api/notifications/channels", json={**telegram(), "secret": None}, headers=h).status_code == 422
    r = client.post("/api/notifications/channels", json=telegram(), headers=h)
    assert r.status_code == 201
    ch = r.json()
    assert ch["has_secret"] and "secret" not in ch and TOKEN not in r.text
    assert TOKEN not in client.get("/api/notifications/channels", headers=h).text
    with session_factory() as s:
        row = s.get(NotificationChannelRow, ch["id"])
        assert row.secret_enc and TOKEN not in row.secret_enc
        assert all(TOKEN not in json.dumps([a.before, a.after]) for a in s.query(AuditLog).all())
    # update without secret keeps it
    upd = client.put(f"/api/notifications/channels/{ch['id']}", json={**telegram(min_severity="critical"), "secret": None}, headers=h)
    assert upd.json()["has_secret"] and upd.json()["min_severity"] == "critical"
    assert client.delete(f"/api/notifications/channels/{ch['id']}", headers=h).status_code == 204


def test_permissions(client, login):
    viewer = login("v", "read_only")
    assert client.get("/api/notifications/channels", headers=viewer).status_code == 200
    assert client.post("/api/notifications/channels", json=telegram(), headers=viewer).status_code == 403
    assert client.put("/api/notifications/policy", json={"cooldown_minutes": 1}, headers=viewer).status_code == 403
    sec = login("s", "security_admin")
    assert client.post("/api/notifications/channels", json=telegram(), headers=sec).status_code == 201
    net = login("n", "network_admin")
    assert client.put("/api/reports/schedules", json=[], headers=net).status_code == 403


def test_test_button_and_history(client, login):
    h = login()
    seen = []
    client.app.state.ctx.notifier.transport = httpx.MockTransport(
        lambda r: seen.append(r) or httpx.Response(200, json={"ok": True}))
    cid = client.post("/api/notifications/channels", json=telegram(), headers=h).json()["id"]
    r = client.post(f"/api/notifications/channels/{cid}/test", headers=h).json()
    assert r == {"ok": True, "attempts": 1, "error": None}
    assert TOKEN in str(seen[0].url)  # really used the decrypted token
    hist = client.get("/api/notifications", headers=h).json()
    assert hist[0]["kind"] == "test" and hist[0]["status"] == "sent" and hist[0]["channel"] == "SOC"

    client.app.state.ctx.notifier.transport = httpx.MockTransport(lambda r: httpx.Response(401, json={"ok": False, "description": "Unauthorized"}))
    r = client.post(f"/api/notifications/channels/{cid}/test", headers=h).json()
    assert not r["ok"] and "Unauthorized" in r["error"]
    assert client.get("/api/notifications?status=failed", headers=h).json()[0]["error"].endswith("Unauthorized")


def test_policy_validation(client, login):
    h = login()
    assert client.put("/api/notifications/policy", json={"timezone": "Mars/Base"}, headers=h).status_code == 422
    r = client.put("/api/notifications/policy", json={"cooldown_minutes": 5, "rate_limit_per_hour": 10}, headers=h)
    assert r.status_code == 200 and client.get("/api/notifications/policy", headers=h).json()["cooldown_minutes"] == 5


def test_agent_events_flow_to_channels(client, login, session_factory, agent):
    """An agent event pulled by the poller reaches the channel through the anti-spam."""
    h = login()
    seen = []
    ctx = client.app.state.ctx
    ctx.notifier.transport = httpx.MockTransport(lambda r: seen.append(json.loads(r.content)) or httpx.Response(200, json={"ok": True}))
    client.post("/api/notifications/channels", json=telegram(min_severity="high"), headers=h)
    events = [Event(type="security.ransomware_suspected", severity=Severity.CRITICAL, source="agent",
                    description="POSIBLE RANSOMWARE desde 192.168.10.35", metadata={"ip": "192.168.10.35", "response": ["isolated"]})
              for _ in range(30)]
    agent.events = lambda after=0: [{"seq": i + 1, "event": e.model_dump(mode="json")} for i, e in enumerate(events) if i + 1 > after]
    from fwpro.api.app import _on_agent_event

    with session_factory() as s:
        assert sync_agent_events(s, agent, on_event=lambda e: _on_agent_event(ctx, e)) == 30
    ctx.notifier.drain()
    assert len(seen) == 1 and seen[0]["text"].startswith("🚨 POSIBLE RANSOMWARE")
    assert ctx.notifier.status()["channels"][1]["cooldowns"] == 1


def test_reports_generate_export_and_schedule(client, login):
    h = login()
    r = client.post("/api/reports", json={"name": "Diario", "period": "daily"}, headers=h)
    assert r.status_code == 201
    rep = r.json()
    wans = next(s for s in rep["sections"] if s["id"] == "wans")
    assert not wans["available"]  # no Prometheus configured in tests: said, not invented
    assert client.get("/api/reports", headers=h).json()[0]["unavailable"]
    pdf = client.get(f"/api/reports/{rep['id']}/export?format=pdf", headers=h)
    assert pdf.headers["content-type"] == "application/pdf" and "attachment" in pdf.headers["content-disposition"]
    assert "Diario" in PdfReader(io.BytesIO(pdf.content)).pages[0].extract_text()
    csv = client.get(f"/api/reports/{rep['id']}/export?format=csv&section=summary", headers=h)
    assert csv.content.decode("utf-8-sig").startswith("Indicador,Valor")
    assert client.get(f"/api/reports/{rep['id']}/export?format=xml", headers=h).status_code == 422
    assert client.post("/api/reports", json={"period": "custom"}, headers=h).status_code == 422

    sent = []
    client.app.state.ctx.notifier.transport = httpx.MockTransport(lambda r: sent.append(r) or httpx.Response(200, json={"ok": True}))
    cid = client.post("/api/notifications/channels", json=telegram(), headers=h).json()["id"]
    bad = client.put("/api/reports/schedules", json=[{"id": 1, "name": "x", "period": "daily", "channel_ids": [99]}], headers=h)
    assert bad.status_code == 422
    sch = client.put("/api/reports/schedules", json=[{"id": 1, "name": "Semanal SOC", "period": "weekly", "hour": 7,
                                                      "format": "pdf", "channel_ids": [cid]}], headers=h).json()
    assert sch[0]["last_run"]  # first automatic run is the next occurrence, not now
    assert client.app.state.ctx.report_scheduler.tick() == []
    run = client.post("/api/reports/schedules/1/run", headers=h).json()
    client.app.state.ctx.notifier.drain()
    assert run["queued_to"] == [cid] and sent[0].url.path.endswith("/sendDocument") and b"%PDF" in sent[0].content


def test_scheduler_sends_when_due(client, login):
    from datetime import datetime, timezone

    h = login()
    ctx = client.app.state.ctx
    sent = []
    ctx.notifier.transport = httpx.MockTransport(lambda r: sent.append(r) or httpx.Response(204))
    cid = client.post("/api/notifications/channels", json={"name": "hook", "kind": "webhook",
                                                           "params": {"url": "https://h.example/r"}}, headers=h).json()["id"]
    ctx.report_scheduler.clock = lambda: datetime(2026, 10, 31, 6, 0, tzinfo=timezone.utc)
    client.put("/api/reports/schedules", json=[{"id": 1, "name": "Diario", "period": "daily", "hour": 7, "format": "json",
                                                "channel_ids": [cid]}], headers=h)
    assert ctx.report_scheduler.tick() == []
    ctx.report_scheduler.clock = lambda: datetime(2026, 10, 31, 7, 1, tzinfo=timezone.utc)
    (rid,) = ctx.report_scheduler.tick()
    assert ctx.report_scheduler.tick() == []  # once per period
    ctx.notifier.drain()
    payload = json.loads(sent[0].content)
    assert payload["kind"] == "report" and payload["report"]["id"] == rid and payload["report"]["period"]["type"] == "daily"
