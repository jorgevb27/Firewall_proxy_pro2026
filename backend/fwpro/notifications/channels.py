"""Delivery to external services. Every call has a short timeout and raises DeliveryError on
failure; the dispatcher retries and records the outcome. A service being down only delays or
loses a notification: it never affects filtering (spec §4)."""

from __future__ import annotations

import hashlib
import hmac
import json
import smtplib
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass
from email.message import EmailMessage

import httpx

from fwpro.notifications.format import Message
from fwpro.notifications.models import ChannelKind

TIMEOUT = httpx.Timeout(10.0, connect=5.0)


class DeliveryError(Exception):
    pass


@dataclass
class Attachment:
    filename: str
    content: bytes
    mime: str  # e.g. application/pdf


def _redact(text: str, secret: str | None) -> str:
    return text.replace(secret, "***") if secret else text


class Sender:
    kind: ChannelKind
    supports_attachments = False

    def send(self, msg: Message, attachment: Attachment | None = None) -> None:
        raise NotImplementedError


class TelegramSender(Sender):
    kind = ChannelKind.TELEGRAM
    supports_attachments = True
    API = "https://api.telegram.org"

    def __init__(self, params: dict, token: str, transport: httpx.BaseTransport | None = None) -> None:
        self.chat_id, self.token, self.transport = params["chat_id"], token, transport

    def send(self, msg: Message, attachment: Attachment | None = None) -> None:
        base = f"{self.API}/bot{self.token}"
        try:
            with httpx.Client(timeout=TIMEOUT, transport=self.transport) as c:
                if attachment is None:
                    r = c.post(f"{base}/sendMessage", json={"chat_id": self.chat_id, "text": msg.text()[:4096],
                                                            "disable_web_page_preview": True})
                else:
                    r = c.post(f"{base}/sendDocument", data={"chat_id": self.chat_id, "caption": msg.text()[:1024]},
                               files={"document": (attachment.filename, attachment.content, attachment.mime)})
        except httpx.HTTPError as exc:  # the URL holds the token: never let it reach logs
            raise DeliveryError(_redact(f"telegram: {exc}", self.token)) from None
        try:
            data = r.json()
        except ValueError:
            data = {}
        if r.status_code != 200 or not data.get("ok"):
            raise DeliveryError(f"telegram HTTP {r.status_code}: {data.get('description') or r.text[:200]}")


class WhatsAppSender(Sender):
    """Meta WhatsApp Business Cloud API (POST /{phone_number_id}/messages)."""

    kind = ChannelKind.WHATSAPP
    API = "https://graph.facebook.com"

    def __init__(self, params: dict, token: str, transport: httpx.BaseTransport | None = None) -> None:
        self.p, self.token, self.transport = params, token, transport

    @staticmethod
    def _param(text: str, limit: int) -> str:
        # template parameters may not contain new lines, tabs or more than 4 consecutive spaces
        return " · ".join(line.strip() for line in text.splitlines() if line.strip())[:limit]

    def _payload(self, to: str, msg: Message) -> dict:
        if self.p["template"]:
            return {"messaging_product": "whatsapp", "to": to, "type": "template", "template": {
                "name": self.p["template"], "language": {"code": self.p["language"]},
                "components": [{"type": "body", "parameters": [
                    {"type": "text", "text": self._param(msg.title, 200)},
                    {"type": "text", "text": self._param(msg.body, 900)},
                ]}],
            }}
        return {"messaging_product": "whatsapp", "to": to, "type": "text",
                "text": {"preview_url": False, "body": msg.text()[:4096]}}

    def send(self, msg: Message, attachment: Attachment | None = None) -> None:
        url = f"{self.API}/{self.p['api_version']}/{self.p['phone_number_id']}/messages"
        errors = []
        with httpx.Client(timeout=TIMEOUT, transport=self.transport, headers={"Authorization": f"Bearer {self.token}"}) as c:
            for to in self.p["to"]:
                try:
                    r = c.post(url, json=self._payload(to, msg))
                except httpx.HTTPError as exc:
                    errors.append(f"{to}: {_redact(str(exc), self.token)}")
                    continue
                if r.status_code >= 300:
                    try:
                        detail = r.json().get("error", {}).get("message", "")
                    except ValueError:
                        detail = r.text[:200]
                    errors.append(f"{to}: HTTP {r.status_code} {detail}")
        if errors:
            raise DeliveryError("whatsapp: " + "; ".join(errors))


class EmailSender(Sender):
    kind = ChannelKind.EMAIL
    supports_attachments = True

    def __init__(self, params: dict, password: str | None,
                 smtp_factory: Callable[..., smtplib.SMTP] | None = None) -> None:
        self.p, self.password = params, password
        self.smtp_factory = smtp_factory

    def _connect(self) -> smtplib.SMTP:
        host, port = self.p["host"], self.p["port"]
        if self.smtp_factory is not None:
            return self.smtp_factory(host, port, self.p["security"])
        if self.p["security"] == "ssl":
            return smtplib.SMTP_SSL(host, port, timeout=15, context=ssl.create_default_context())
        smtp = smtplib.SMTP(host, port, timeout=15)
        if self.p["security"] == "starttls":
            smtp.starttls(context=ssl.create_default_context())
        return smtp

    def send(self, msg: Message, attachment: Attachment | None = None) -> None:
        email = EmailMessage()
        email["Subject"] = f"[Sistema PRO] {msg.title}"
        email["From"] = self.p["from_addr"]
        email["To"] = ", ".join(self.p["to"])
        email.set_content(msg.body + "\n\n-- \nSistema PRO · notificación automática")
        if attachment is not None:
            maintype, _, subtype = attachment.mime.partition("/")
            email.add_attachment(attachment.content, maintype=maintype, subtype=subtype, filename=attachment.filename)
        try:
            smtp = self._connect()
            try:
                if self.p["username"]:
                    smtp.login(self.p["username"], self.password or "")
                smtp.send_message(email)
            finally:
                try:
                    smtp.quit()
                except (smtplib.SMTPException, OSError):
                    pass
        except (smtplib.SMTPException, OSError, ssl.SSLError) as exc:
            raise DeliveryError(_redact(f"smtp: {exc}", self.password)) from None


class WebhookSender(Sender):
    """POST JSON. With a secret, `X-Fwpro-Signature: sha256=<hex HMAC of timestamp.body>` and
    `X-Fwpro-Timestamp` let the receiver authenticate the call and reject replays."""

    kind = ChannelKind.WEBHOOK
    supports_attachments = True

    def __init__(self, params: dict, secret: str | None, transport: httpx.BaseTransport | None = None,
                 clock: Callable[[], float] = time.time) -> None:
        self.url, self.secret, self.transport, self.clock = params["url"], secret, transport, clock

    def headers(self, body: bytes) -> dict:
        ts = str(int(self.clock()))
        h = {"Content-Type": "application/json", "User-Agent": "SistemaPRO-notify/1", "X-Fwpro-Timestamp": ts}
        if self.secret:
            sig = hmac.new(self.secret.encode(), ts.encode() + b"." + body, hashlib.sha256).hexdigest()
            h["X-Fwpro-Signature"] = f"sha256={sig}"
        return h

    def send(self, msg: Message, attachment: Attachment | None = None) -> None:
        payload = {"source": "sistema-pro", **msg.as_dict()}
        if attachment is not None and attachment.mime == "application/json":
            payload["report"] = json.loads(attachment.content)
        elif attachment is not None:
            payload["attachment"] = {"filename": attachment.filename, "mime": attachment.mime, "size": len(attachment.content),
                                     "note": "binary attachments are not embedded; download from the dashboard"}
        body = json.dumps(payload, ensure_ascii=False, default=str).encode()
        try:
            with httpx.Client(timeout=TIMEOUT, transport=self.transport, follow_redirects=False) as c:
                r = c.post(self.url, content=body, headers=self.headers(body))
        except httpx.HTTPError as exc:
            raise DeliveryError(f"webhook: {exc}") from None
        if r.status_code >= 300:
            raise DeliveryError(f"webhook HTTP {r.status_code}: {r.text[:200]}")


def make_sender(kind: ChannelKind, params: dict, secret: str | None, *, transport: httpx.BaseTransport | None = None,
                smtp_factory=None) -> Sender:  # noqa: ANN001
    if kind == ChannelKind.TELEGRAM:
        return TelegramSender(params, secret or "", transport)
    if kind == ChannelKind.WHATSAPP:
        return WhatsAppSender(params, secret or "", transport)
    if kind == ChannelKind.EMAIL:
        return EmailSender(params, secret, smtp_factory)
    return WebhookSender(params, secret, transport)
