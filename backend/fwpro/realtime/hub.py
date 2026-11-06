"""Fan-out of live messages to WebSocket/SSE clients (spec §18).

Producers are background threads (agent poller, event ingestion) and request handlers; consumers
are asyncio tasks. Each client gets a bounded queue: a slow client loses its oldest messages
instead of slowing everybody else down or growing memory without limit.

Scope: in-process, i.e. one API worker. Several API instances (HA, phase 8) need a shared broker
(Redis pub/sub) behind this same interface.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
from typing import Any

log = logging.getLogger(__name__)


class Hub:
    def __init__(self, queue_size: int = 100) -> None:
        self.queue_size = queue_size
        self._clients: set[asyncio.Queue] = set()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._lock = threading.Lock()
        self.last_snapshot: dict | None = None

    def bind(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    @property
    def clients(self) -> int:
        return len(self._clients)

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=self.queue_size)
        with self._lock:
            self._clients.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        with self._lock:
            self._clients.discard(q)

    def _deliver(self, message: str) -> None:
        with self._lock:
            clients = list(self._clients)
        for q in clients:
            if q.full():
                try:
                    q.get_nowait()  # drop the oldest message for this slow client
                except asyncio.QueueEmpty:
                    pass
            q.put_nowait(message)

    def publish(self, type_: str, data: Any) -> None:
        """Thread-safe. Messages are JSON: {"type": ..., "data": ...}."""
        if type_ == "snapshot":
            self.last_snapshot = data
        message = json.dumps({"type": type_, "data": data}, default=str)
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            self._deliver(message)
        else:
            loop.call_soon_threadsafe(self._deliver, message)
