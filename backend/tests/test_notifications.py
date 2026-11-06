import hashlib
import hmac
import json

import httpx
import pytest
from pydantic import SecretStr

from fwpro.core.config import Settings
from fwpro.core.events import Event, Severity
from fwpro.core.secretbox import SecretBox, SecretBoxError
from fwpro.database.models import Base, Device, NotificationChannelRow, NotificationRow
from fwpro.database.session import make_engine, make_session_factory
from fwpro.notifications.channels import (
    Attachment, DeliveryError, EmailSender, TelegramSender, WebhookSender, WhatsAppSender,
)
from fwpro.notifications.classify import classify, group_key
from fwpro.notifications.format import Message
from fwpro.notifications.models import AntiSpamPolicy, Category, ChannelConfig
from fwpro.notifications.service import Notifier
from fwpro.notifications.throttle import AntiSpam


class Clock:
    def __init__(self, t: float = 1_000_000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def ev(type_: str, desc: str = "x", sev: Severity = Severity.HIGH, **meta) -> Event:
    return Event(type=type_, severity=sev, source="agent", description=desc, metadata=meta)


def spam(clock: Clock, **policy) -> AntiSpam:
    p = AntiSpamPolicy(**policy)
    return AntiSpam(lambda: p, lambda: {"192.168.10.35": "PC-CONTABILIDAD-03"}, clock)


# ---------------------------------------------------------------------------- classification


@pytest.mark.parametrize("event,category", [
    (ev("file.malware"), Category.MALWARE),
    (ev("sandbox.malicious"), Category.MALWARE),
    (ev("security.ransomware_suspected"), Category.RANSOMWARE),
    (ev("file.suspicious"), Category.SUSPICIOUS_FILE),
    (ev("security.device_isolated"), Category.ISOLATED),
    (ev("ids.alert", "ET SCAN Nmap (detectado)", ids_action="allowed"), Category.IDS),
    (ev("ids.alert", "ET EXPLOIT foo (bloqueado por IPS)", ids_action="blocked"), Category.IPS),
    (ev("ids.alert", "ET POLICY OpenVPN Initial Packet (detectado)"), Category.VPN),
    (ev("ids.alert", "ET POLICY WireGuard handshake"), Category.VPN),
    (ev("wan.down"), Category.WAN_DOWN),
    (ev("wan.failover"), Category.FAILOVER),
    (ev("device.unknown"), Category.UNKNOWN_DEVICE),
    (ev("security.port_scan"), Category.PORT_SCAN),
    (ev("service.proxy_down"), Category.SYSTEM),
    (ev("config.applied"), None),
    (ev("auth.login"), None),
])
def test_classify(event, category):
    assert classify(event) == category


def test_group_key_uses_device_and_signature():
    a = ev("ids.alert", ip="10.0.0.5", sid=2001219)
    assert group_key(a) == group_key(ev("ids.alert", ip="10.0.0.5", sid=2001219))
    assert group_key(a) != group_key(ev("ids.alert", ip="10.0.0.6", sid=2001219))
    assert group_key(a) != group_key(ev("ids.alert", ip="10.0.0.5", sid=1))


# ---------------------------------------------------------------------------- anti-spam (spec §40)


def test_thousand_alerts_become_one_message_and_one_summary():
    clock = Clock()
    s = spam(clock, cooldown_minutes=10)
    sent = []
    for i in range(1248):
        clock.t += 0.2  # ~4 minutes in total
        sent += s.offer(ev("security.ransomware_suspected", "POSIBLE RANSOMWARE desde 192.168.10.35",
                           Severity.CRITICAL, ip="192.168.10.35", response=["isolated"]), Category.RANSOMWARE)
    assert len(sent) == 1
    first = sent[0]
    assert first.title == "🚨 POSIBLE RANSOMWARE"
    assert "PC-CONTABILIDAD-03 (192.168.10.35)" in first.body
    assert "Equipo aislado automáticamente." in first.body
    assert s.tick() == []  # cooldown still running
    clock.t += 600
    (summary,) = s.tick()
    assert summary.kind == "summary"
    assert "Se detectaron 1.247 eventos más" in summary.body and "en 4 minutos" in summary.body
    assert "desde PC-CONTABILIDAD-03" in summary.body
    assert s.windows == {}


def test_escalation_is_not_held_back_by_cooldown():
    clock = Clock()
    s = spam(clock)
    assert len(s.offer(ev("ids.alert", "A", Severity.WARNING, ip="10.0.0.5", sid=1), Category.IDS)) == 1
    assert s.offer(ev("ids.alert", "A", Severity.WARNING, ip="10.0.0.5", sid=1), Category.IDS) == []
    out = s.offer(ev("ids.alert", "A", Severity.CRITICAL, ip="10.0.0.5", sid=1), Category.IDS)
    assert len(out) == 1 and out[0].severity == Severity.CRITICAL


def test_rate_limit_goes_to_digest_and_critical_bypasses():
    clock = Clock()
    s = spam(clock, cooldown_minutes=0, rate_limit_per_hour=3, digest_minutes=15)
    out = []
    for i in range(10):
        out += s.offer(ev("device.unknown", f"equipo {i}", Severity.WARNING, ip=f"10.0.0.{i}"), Category.UNKNOWN_DEVICE)
    assert len(out) == 3
    assert sum(e.count for e in s.digest.values()) == 7
    assert len(s.offer(ev("file.malware", "m", Severity.CRITICAL, ip="10.0.0.99"), Category.MALWARE)) == 1
    clock.t += 15 * 60
    (digest,) = s.tick()
    assert digest.kind == "digest" and digest.count == 7
    assert "7 notificaciones retenidas" in digest.body and "Equipo desconocido: 7" in digest.body
    # the hour slides: messages flow again
    clock.t += 3600
    assert len(s.offer(ev("device.unknown", "otro", Severity.WARNING, ip="10.0.1.1"), Category.UNKNOWN_DEVICE)) == 1


def test_simulated_response_is_labelled():
    clock = Clock()
    (m,) = spam(clock).offer(ev("file.malware", "MALWARE: x.exe", Severity.HIGH, ip="10.0.0.5", response=["would_isolated"]),
                             Category.MALWARE)
    assert "(simulación)" in m.body


# ---------------------------------------------------------------------------- channels


def msg() -> Message:
    return Message("🚨 POSIBLE RANSOMWARE", "detalle\nlínea 2", Severity.CRITICAL, "ransomware")


def test_telegram_sends_and_redacts_token():
    token = "123456:" + "A" * 35
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, json={"ok": True, "result": {}})

    TelegramSender({"chat_id": "-100123"}, token, httpx.MockTransport(handler)).send(msg())
    assert seen[0].url.path == f"/bot{token}/sendMessage"
    body = json.loads(seen[0].content)
    assert body["chat_id"] == "-100123" and body["text"].startswith("🚨 POSIBLE RANSOMWARE\n\ndetalle")

    def boom(req):
        raise httpx.ConnectError(f"cannot reach {req.url}")

    with pytest.raises(DeliveryError) as exc:
        TelegramSender({"chat_id": "1"}, token, httpx.MockTransport(boom)).send(msg())
    assert token not in str(exc.value) and "***" in str(exc.value)

    bad = httpx.MockTransport(lambda r: httpx.Response(400, json={"ok": False, "description": "chat not found"}))
    with pytest.raises(DeliveryError, match="chat not found"):
        TelegramSender({"chat_id": "1"}, token, bad).send(msg())


def test_telegram_document_for_reports():
    seen = []
    t = httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200, json={"ok": True}))
    TelegramSender({"chat_id": "1"}, "1:" + "b" * 35, t).send(msg(), Attachment("r.pdf", b"%PDF-1.4", "application/pdf"))
    assert seen[0].url.path.endswith("/sendDocument") and b"%PDF-1.4" in seen[0].content


def test_whatsapp_template_and_text():
    seen = []
    t = httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(200, json={"messages": [{"id": "x"}]}))
    p = {"phone_number_id": "1234567890", "to": ["5491100000000", "5491100000001"], "template": "fwpro_alert",
         "language": "es", "api_version": "v21.0"}
    WhatsAppSender(p, "tok", t).send(msg())
    assert len(seen) == 2 and seen[0].url.path == "/v21.0/1234567890/messages"
    assert seen[0].headers["authorization"] == "Bearer tok"
    body = json.loads(seen[0].content)
    params = body["template"]["components"][0]["parameters"]
    assert body["type"] == "template" and "\n" not in params[1]["text"] and params[1]["text"] == "detalle · línea 2"
    seen.clear()
    WhatsAppSender({**p, "template": ""}, "tok", t).send(msg())
    assert json.loads(seen[0].content)["text"]["body"].startswith("🚨")
    err = httpx.MockTransport(lambda r: httpx.Response(400, json={"error": {"message": "Re-engagement message"}}))
    with pytest.raises(DeliveryError, match="Re-engagement"):
        WhatsAppSender({**p, "template": ""}, "tok", err).send(msg())


def test_webhook_signature_verifies():
    seen = []
    t = httpx.MockTransport(lambda r: seen.append(r) or httpx.Response(204))
    WebhookSender({"url": "https://hooks.example/fw"}, "s3cret", t, clock=lambda: 1700000000).send(msg())
    r = seen[0]
    expected = hmac.new(b"s3cret", b"1700000000." + r.content, hashlib.sha256).hexdigest()
    assert r.headers["x-fwpro-signature"] == f"sha256={expected}"
    assert json.loads(r.content)["category"] == "ransomware"
    with pytest.raises(DeliveryError):
        WebhookSender({"url": "https://hooks.example/fw"}, None, httpx.MockTransport(lambda r: httpx.Response(500))).send(msg())


class FakeSMTP:
    instances: list = []

    def __init__(self, host, port, security):
        self.host, self.port, self.security = host, port, security
        self.logged, self.sent = None, []
        FakeSMTP.instances.append(self)

    def login(self, u, p):
        self.logged = (u, p)

    def send_message(self, m):
        self.sent.append(m)

    def quit(self):
        pass


def test_email_with_attachment():
    FakeSMTP.instances.clear()
    p = {"host": "smtp.example.com", "port": 587, "security": "starttls", "username": "fw", "from_addr": "fw@example.com",
         "to": ["soc@example.com"]}
    EmailSender(p, "pw", FakeSMTP).send(msg(), Attachment("r.pdf", b"%PDF", "application/pdf"))
    s = FakeSMTP.instances[0]
    m = s.sent[0]
    assert s.logged == ("fw", "pw") and m["Subject"] == "[Sistema PRO] 🚨 POSIBLE RANSOMWARE" and m["To"] == "soc@example.com"
    assert [a.get_filename() for a in m.iter_attachments()] == ["r.pdf"]


def test_channel_validation():
    with pytest.raises(ValueError):
        ChannelConfig(name="w", kind="whatsapp", params={"phone_number_id": "123456", "to": ["12ab"]})
    with pytest.raises(ValueError):
        ChannelConfig(name="e", kind="email", params={"host": "smtp;rm", "from_addr": "a@b.co", "to": ["c@d.co"]})
    with pytest.raises(ValueError):
        ChannelConfig(name="h", kind="webhook", params={"url": "ftp://x"})
    c = ChannelConfig(name="t", kind="telegram", params={"chat_id": "@soc_alerts"}, min_severity="high")
    assert c.wants(Category.MALWARE, Severity.CRITICAL) and not c.wants(Category.MALWARE, Severity.WARNING)


def test_secretbox_roundtrip_and_key_change():
    s = Settings(database_url="sqlite://", jwt_secret=SecretStr("y" * 40))
    box = SecretBox.from_settings(s)
    token = box.encrypt("123:abc")
    assert token != "123:abc" and box.decrypt(token) == "123:abc"
    other = SecretBox.from_settings(Settings(database_url="sqlite://", jwt_secret=SecretStr("z" * 40)))
    with pytest.raises(SecretBoxError):
        other.decrypt(token)


# ---------------------------------------------------------------------------- dispatcher


@pytest.fixture
def factory():
    engine = make_engine("sqlite://")
    Base.metadata.create_all(engine)
    yield make_session_factory(engine)
    engine.dispose()


def _box():
    return SecretBox.from_settings(Settings(database_url="sqlite://", jwt_secret=SecretStr("y" * 40)))


def test_notifier_end_to_end_with_retries_and_history(factory):
    box = _box()
    with factory() as s:
        s.add(Device(mac="aa:bb:cc:00:00:35", ip="192.168.10.35", hostname="PC-CONTABILIDAD-03"))
        s.add(NotificationChannelRow(id=1, config=ChannelConfig(name="SOC Telegram", kind="telegram", params={"chat_id": "1"},
                                                               min_severity="high").model_dump(mode="json"),
                                     secret_enc=box.encrypt("1:" + "c" * 35)))
        s.add(NotificationChannelRow(id=2, config=ChannelConfig(name="Solo WAN", kind="webhook", params={"url": "https://h.example/x"},
                                                               categories=["wan_down"], min_severity="info").model_dump(mode="json")))
        s.commit()
    calls = {"n": 0}

    def flaky(req: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(502, text="bad gateway")
        return httpx.Response(200, json={"ok": True})

    sleeps = []
    n = Notifier(factory, box, transport=httpx.MockTransport(flaky), sleep=sleeps.append)
    n.handle(ev("security.ransomware_suspected", "POSIBLE RANSOMWARE", Severity.CRITICAL, ip="192.168.10.35"))
    n.handle(ev("config.applied", "v2", Severity.INFO))  # not notifiable
    n.handle(ev("device.unknown", "nuevo", Severity.WARNING))  # below the Telegram threshold, not a webhook category
    assert n.queue.qsize() == 1
    assert n.drain() == 1
    assert sleeps == [2.0]  # retried once
    with factory() as s:
        (row,) = s.query(NotificationRow).all()
        assert row.status == "sent" and row.attempts == 2 and row.channel_name == "SOC Telegram"
        assert "PC-CONTABILIDAD-03" in row.body


def test_notifier_never_raises_and_records_failures(factory):
    box = _box()
    with factory() as s:
        s.add(NotificationChannelRow(id=1, config=ChannelConfig(name="hook", kind="webhook", params={"url": "https://h.example/x"},
                                                               min_severity="info").model_dump(mode="json")))
        s.commit()
    n = Notifier(factory, box, transport=httpx.MockTransport(lambda r: httpx.Response(503)), sleep=lambda s: None)
    n.handle(ev("wan.down", "WAN1 sin conexión", Severity.HIGH, wan_id=1))
    n.drain()
    with factory() as s:
        (row,) = s.query(NotificationRow).all()
        assert row.status == "failed" and row.attempts == 3 and "503" in row.error


def test_notifier_queue_is_bounded(factory):
    with factory() as s:
        s.add(NotificationChannelRow(id=1, config=ChannelConfig(name="hook", kind="webhook", params={"url": "https://h.example/x"},
                                                               min_severity="info").model_dump(mode="json")))
        s.commit()
    n = Notifier(factory, _box(), max_queue=2)
    for i in range(5):  # different devices: no deduplication
        n.handle(ev("device.unknown", f"d{i}", Severity.WARNING, ip=f"10.0.0.{i}"))
    assert n.queue.qsize() == 2 and n.dropped == 3
