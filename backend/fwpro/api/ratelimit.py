"""Per-client-IP rate limiting (spec §56), in process: a sliding one-minute window per IP, with a
stricter budget for the authentication endpoints (on top of the per-account lockout).

One API instance only: with several instances behind a balancer each keeps its own counters, so
the effective limit is multiplied by the number of instances (documented for HA).
"""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable

AUTH_PREFIXES = ("/api/auth/login", "/api/auth/mfa/verify")
EXEMPT = ("/api/health", "/metrics", "/api/ws", "/api/events/stream")


class RateLimiter:
    def __init__(self, per_minute: int, auth_per_minute: int, clock: Callable[[], float] = time.monotonic,
                 max_clients: int = 50_000) -> None:
        self.per_minute = per_minute
        self.auth_per_minute = auth_per_minute
        self.clock = clock
        self.max_clients = max_clients
        self._hits: dict[tuple[str, str], deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, ip: str, path: str) -> float | None:
        """None = allowed; otherwise seconds until the next request would be allowed."""
        if path.startswith(EXEMPT):
            return None
        auth = path.startswith(AUTH_PREFIXES)
        limit = self.auth_per_minute if auth else self.per_minute
        if limit <= 0:
            return None
        now = self.clock()
        key = (ip, "auth" if auth else "api")
        with self._lock:
            q = self._hits.get(key)
            if q is None:
                if len(self._hits) >= self.max_clients:
                    self._evict(now)
                q = self._hits[key] = deque()
            while q and now - q[0] >= 60:
                q.popleft()
            if len(q) >= limit:
                return max(1.0, 60 - (now - q[0]))
            q.append(now)
        return None

    def _evict(self, now: float) -> None:
        for k in [k for k, q in self._hits.items() if not q or now - q[-1] >= 60]:
            del self._hits[k]
