"""Event model (spec §64) and a minimal in-process event bus (spec §41).

The bus is deliberately simple in phase 1: synchronous fan-out to subscribers. A failing
subscriber is logged and skipped; it can never break the publisher. Phase 3 adds a Redis
publisher (dashboard websocket) and phase 7 the notification channels, both as subscribers.
"""

from __future__ import annotations

import logging
import uuid
from collections import defaultdict
from collections.abc import Callable
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field

log = logging.getLogger(__name__)


class Severity(StrEnum):
    INFO = "info"
    WARNING = "warning"
    HIGH = "high"
    CRITICAL = "critical"


class Event(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    type: str
    severity: Severity = Severity.INFO
    source: str
    device: str | None = None
    ip: str | None = None
    mac: str | None = None
    user: str | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    description: str
    action: str | None = None
    status: str = "new"
    metadata: dict[str, Any] = Field(default_factory=dict)


Subscriber = Callable[[Event], None]


class EventBus:
    def __init__(self) -> None:
        self._subs: dict[str, list[Subscriber]] = defaultdict(list)

    def subscribe(self, subscriber: Subscriber, event_type: str = "*") -> None:
        """Subscribe to an exact type, a prefix ending in `.*` (e.g. `wan.*`), or `*`."""
        self._subs[event_type].append(subscriber)

    def _matching(self, event_type: str) -> list[Subscriber]:
        subs = list(self._subs.get(event_type, ())) + list(self._subs.get("*", ()))
        for key, handlers in self._subs.items():
            if key.endswith(".*") and event_type.startswith(key[:-1]):
                subs.extend(handlers)
        return subs

    def publish(self, event: Event) -> None:
        for sub in self._matching(event.type):
            try:
                sub(event)
            except Exception:  # noqa: BLE001 - a subscriber must never break the publisher
                log.exception("event subscriber %r failed for %s", sub, event.type)
