"""Notification dispatcher: an event bus subscriber (spec §41) feeding every channel through its
own anti-spam state, and a bounded queue drained by a worker thread with retries.

`handle()` never blocks on the network and never raises, so a slow or dead external service
cannot delay event ingestion; when the queue is full, messages are dropped and counted.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from fwpro.core.events import Event, Severity
from fwpro.core.secretbox import SecretBox, SecretBoxError
from fwpro.database import settings as settings_repo
from fwpro.database.models import Device, NotificationChannelRow, NotificationRow
from fwpro.notifications.channels import Attachment, DeliveryError, Sender, make_sender
from fwpro.notifications.classify import classify
from fwpro.notifications.format import Message
from fwpro.notifications.models import AntiSpamPolicy, ChannelConfig
from fwpro.notifications.throttle import AntiSpam

log = logging.getLogger(__name__)


@dataclass
class _Channel:
    id: int
    config: ChannelConfig
    secret_enc: str | None
    spam: AntiSpam


class Notifier:
    def __init__(self, session_factory: sessionmaker[Session], box: SecretBox, *, clock: Callable[[], float] = time.time,
                 transport: httpx.BaseTransport | None = None, smtp_factory=None, max_queue: int = 2000,  # noqa: ANN001
                 retry_delays: tuple[float, ...] = (2.0, 10.0), sleep: Callable[[float], None] = time.sleep) -> None:
        self.session_factory = session_factory
        self.box = box
        self.clock = clock
        self.transport = transport
        self.smtp_factory = smtp_factory
        self.retry_delays = retry_delays
        self.sleep = sleep
        self.lock = threading.RLock()
        self.channels: dict[int, _Channel] = {}
        self.policy = AntiSpamPolicy()
        self.queue: queue.Queue[tuple[int, Message, Attachment | None]] = queue.Queue(maxsize=max_queue)
        self.dropped = 0
        self._loaded = False
        self._names: dict[str, str] = {}
        self._names_at = -1e18

    # ------------------------------------------------------------------ configuration
    def reload(self) -> None:
        with self.session_factory() as s:
            policy = settings_repo.get_model(s, settings_repo.NOTIFICATIONS, AntiSpamPolicy) or AntiSpamPolicy()
            rows = list(s.scalars(select(NotificationChannelRow)))
        with self.lock:
            self.policy = policy
            fresh: dict[int, _Channel] = {}
            for r in rows:
                try:
                    cfg = ChannelConfig.model_validate(r.config)
                except ValueError:
                    log.error("notification channel %s has an invalid configuration; skipped", r.id)
                    continue
                old = self.channels.get(r.id)
                spam = old.spam if old else AntiSpam(lambda: self.policy, self.names, self.clock)
                fresh[r.id] = _Channel(r.id, cfg, r.secret_enc, spam)
            self.channels = fresh
            self._loaded = True

    def _ensure_loaded(self) -> None:
        if not self._loaded:
            self.reload()

    def names(self) -> dict[str, str]:
        """IP -> hostname from the inventory, refreshed every minute (messages name the device)."""
        now = self.clock()
        if now - self._names_at >= 60:
            self._names_at = now
            try:
                with self.session_factory() as s:
                    names: dict[str, str] = {}
                    for d in s.scalars(select(Device)):
                        for ip in (d.ip, d.last_ip):
                            if ip and d.hostname:
                                names.setdefault(ip, d.hostname)
                self._names = names
            except Exception:  # noqa: BLE001 - database down: keep the last known names
                log.debug("device names unavailable", exc_info=True)
        return self._names

    # ------------------------------------------------------------------ event bus subscriber
    def handle(self, event: Event) -> None:
        try:
            category = classify(event)
            if category is None:
                return
            self._ensure_loaded()
            with self.lock:
                for ch in self.channels.values():
                    if ch.config.wants(category, event.severity):
                        for msg in ch.spam.offer(event, category):
                            self._enqueue(ch.id, msg)
        except Exception:  # noqa: BLE001 - notifications must never break ingestion
            log.exception("notification handling failed for %s", event.type)

    def tick(self) -> None:
        self._ensure_loaded()
        with self.lock:
            for ch in self.channels.values():
                for msg in ch.spam.tick():
                    self._enqueue(ch.id, msg)

    def _enqueue(self, channel_id: int, msg: Message, attachment: Attachment | None = None) -> None:
        try:
            self.queue.put_nowait((channel_id, msg, attachment))
        except queue.Full:
            self.dropped += 1
            log.warning("notification queue full: dropped %s for channel %s", msg.title, channel_id)

    def enqueue_report(self, channel_ids: list[int], msg: Message, attachment: Attachment) -> None:
        for cid in channel_ids:
            self._enqueue(cid, msg, attachment)

    # ------------------------------------------------------------------ delivery
    def _sender(self, ch: _Channel) -> Sender:
        secret = self.box.decrypt(ch.secret_enc) if ch.secret_enc else None
        return make_sender(ch.config.kind, ch.config.params, secret, transport=self.transport, smtp_factory=self.smtp_factory)

    def deliver(self, channel_id: int, msg: Message, attachment: Attachment | None = None, *, retries: bool = True) -> dict:
        with self.lock:
            ch = self.channels.get(channel_id)
        if ch is None:
            return {"ok": False, "error": "channel deleted"}
        attempts, error = 0, ""
        delays = (0.0, *self.retry_delays) if retries else (0.0,)
        try:
            sender = self._sender(ch)
            if attachment is not None and not sender.supports_attachments:
                msg = Message(msg.title, msg.body + "\nEl archivo está disponible en el dashboard (Reportes).",
                              msg.severity, msg.category, kind=msg.kind, count=msg.count)
                attachment = None
            for delay in delays:
                if delay:
                    self.sleep(delay)
                attempts += 1
                try:
                    sender.send(msg, attachment)
                    error = ""
                    break
                except DeliveryError as exc:
                    error = str(exc)
                    log.warning("notification to %s failed (attempt %d): %s", ch.config.name, attempts, error)
        except SecretBoxError as exc:
            error = str(exc)
        self._record(ch, msg, attempts, error)
        return {"ok": not error, "attempts": attempts, "error": error or None}

    def _record(self, ch: _Channel, msg: Message, attempts: int, error: str) -> None:
        try:
            with self.session_factory() as s:
                s.add(NotificationRow(channel_id=ch.id, channel_name=ch.config.name, kind=msg.kind, category=msg.category,
                                      severity=msg.severity.value, title=msg.title[:200], body=msg.body,
                                      event_ids=msg.event_ids, status="failed" if error else "sent",
                                      attempts=attempts, error=error[:2000]))
                s.commit()
        except Exception:  # noqa: BLE001 - the history is best effort
            log.exception("could not record notification")

    def drain(self) -> int:
        n = 0
        while True:
            try:
                cid, msg, att = self.queue.get_nowait()
            except queue.Empty:
                return n
            self.deliver(cid, msg, att)
            n += 1

    def send_test(self, channel_id: int) -> dict:
        self.reload()
        msg = Message("✅ PRUEBA DE NOTIFICACIÓN", "Canal configurado correctamente en Sistema PRO.", Severity.INFO,
                      "test", kind="test")
        return self.deliver(channel_id, msg, retries=False)

    # ------------------------------------------------------------------ threads
    def run_worker(self, stop: threading.Event) -> None:
        while not stop.is_set():
            try:
                cid, msg, att = self.queue.get(timeout=1)
            except queue.Empty:
                continue
            try:
                self.deliver(cid, msg, att)
            except Exception:  # noqa: BLE001
                log.exception("notification worker error")

    def status(self) -> dict:
        with self.lock:
            return {
                "queue": self.queue.qsize(), "dropped": self.dropped,
                "channels": {cid: {**ch.spam.stats, "cooldowns": len(ch.spam.windows),
                                   "digest_pending": sum(e.count for e in ch.spam.digest.values())}
                             for cid, ch in self.channels.items()},
            }
