"""Agent-side navigation collector: tails the Squid and Unbound logs, enriches records (MAC,
application, decision) and keeps a bounded in-memory window plus a JSONL file for shipping to the
high-volume log store in phase 3 (spec §46: per-request data never goes to PostgreSQL)."""

from __future__ import annotations

import json
import os
import threading
from collections import Counter, defaultdict, deque
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fwpro.applications.catalog import Classifier
from fwpro.dns.unbound import QUERY_LOG, blocked_domains
from fwpro.navigation.parsers import NavRecord, parse_squid_line, parse_unbound_line
from fwpro.proxy.squid import ACCESS_LOG
from fwpro.state.models import DesiredState, ProxyAction


class LogTailer:
    """Follows a file across rotation. Starts at the end: history is not replayed on restart."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._inode: int | None = None
        self._offset = 0
        self._started = False

    def read_lines(self, max_bytes: int = 4 * 1024 * 1024) -> list[str]:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return []
        if not self._started:
            self._started, self._inode, self._offset = True, st.st_ino, st.st_size
            return []
        if st.st_ino != self._inode or st.st_size < self._offset:  # rotated or truncated
            self._inode, self._offset = st.st_ino, 0
        if st.st_size == self._offset:
            return []
        with self.path.open("rb") as f:
            f.seek(self._offset)
            data = f.read(max_bytes)
        end = data.rfind(b"\n")
        if end < 0:
            return []
        self._offset += end + 1
        return data[: end + 1].decode("utf-8", errors="replace").splitlines()


def _in_domains(domain: str | None, domains: set[str]) -> bool:
    if not domain:
        return False
    labels = domain.split(".")
    return any(".".join(labels[i:]) in domains for i in range(len(labels)))


class NavigationCollector:
    def __init__(
        self,
        state: Callable[[], DesiredState | None],
        mac_lookup: Callable[[str], str | None],
        sink: Path | None,
        *,
        squid_log: Path = Path(ACCESS_LOG),
        dns_log: Path = Path(QUERY_LOG),
        maxlen: int = 100_000,
        sink_max_bytes: int = 200 * 1024 * 1024,
    ) -> None:
        self._state = state
        self._mac_lookup = mac_lookup
        self.sink = sink
        self.sink_max_bytes = sink_max_bytes
        self.tailers = {"proxy": LogTailer(squid_log), "dns": LogTailer(dns_log)}
        self.records: deque[NavRecord] = deque(maxlen=maxlen)
        self.lock = threading.Lock()
        self._ctx_hash: str | None = None
        self._classifier = Classifier([])
        self._rule_actions: dict[str, str] = {}
        self._dns_blocked: set[str] = set()
        self._https_port: int | None = None

    def _refresh_context(self, state: DesiredState) -> None:
        h = state.content_hash()
        if h == self._ctx_hash:
            return
        self._ctx_hash = h
        self._classifier = Classifier(state.applications)
        self._rule_actions = {str(r.id): r.action.value for r in state.proxy_rules}
        self._rule_actions["default"] = state.proxy.default_action.value
        self._dns_blocked = set(blocked_domains(state)) if state.dns.enabled else set()
        self._https_port = state.proxy.https_intercept_port if state.proxy.https_sni_filter else None

    def enrich(self, rec: NavRecord) -> NavRecord:
        if rec.client_mac is None:
            rec.client_mac = self._mac_lookup(rec.client_ip)
        match = self._classifier.classify(rec.domain, rec.server_ip, rec.server_port, "tcp" if rec.source == "proxy" else None)
        rec.application, rec.confidence = match.application, match.confidence.value
        if rec.source == "proxy" and rec.rule in self._rule_actions:
            rec.action = "allow" if self._rule_actions[rec.rule] == ProxyAction.ALLOW.value else "deny"
        elif rec.source == "proxy" and rec.action is None:
            rec.action = "allow"
        elif rec.source == "dns":
            rec.action = "blocked" if _in_domains(rec.domain, self._dns_blocked) else "resolved"
        return rec

    def poll(self) -> int:
        state = self._state()
        if state is None:
            return 0
        self._refresh_context(state)
        new: list[NavRecord] = []
        for line in self.tailers["proxy"].read_lines():
            if (rec := parse_squid_line(line, self._https_port)) is not None:
                new.append(self.enrich(rec))
        for line in self.tailers["dns"].read_lines():
            if (rec := parse_unbound_line(line)) is not None:
                new.append(self.enrich(rec))
        if not new:
            return 0
        with self.lock:
            self.records.extend(new)
        self._write_sink(new)
        return len(new)

    def _write_sink(self, records: list[NavRecord]) -> None:
        if self.sink is None:
            return
        self.sink.parent.mkdir(parents=True, exist_ok=True)
        if self.sink.exists() and self.sink.stat().st_size > self.sink_max_bytes:
            os.replace(self.sink, self.sink.with_suffix(".1.jsonl"))
        with self.sink.open("a", encoding="utf-8") as f:
            for r in records:
                f.write(json.dumps(r.to_dict()) + "\n")

    # ------------------------------------------------------------------ queries
    def query(self, *, ip: str | None = None, domain: str | None = None, application: str | None = None,
              source: str | None = None, action: str | None = None, limit: int = 200) -> list[dict]:
        out = []
        with self.lock:
            for rec in reversed(self.records):
                if ip and rec.client_ip != ip:
                    continue
                if domain and (not rec.domain or domain not in rec.domain):
                    continue
                if application and rec.application != application:
                    continue
                if source and rec.source != source:
                    continue
                if action and rec.action != action:
                    continue
                out.append(rec.to_dict())
                if len(out) >= limit:
                    break
        return out

    def usage(self, minutes: int = 60, top: int = 20) -> dict:
        since = datetime.now(timezone.utc) - timedelta(minutes=minutes)
        apps: dict[str, dict] = defaultdict(lambda: {"hits": 0, "bytes": 0, "devices": set(), "blocked": 0})
        domains: Counter[str] = Counter()
        devices: Counter[str] = Counter()
        device_bytes: Counter[str] = Counter()
        with self.lock:
            window = [r for r in self.records if r.timestamp >= since]
        for r in window:
            key = r.application or "unknown"
            a = apps[key]
            a["hits"] += 1
            a["bytes"] += (r.bytes_received or 0) + (r.bytes_sent or 0)
            a["devices"].add(r.client_ip)
            if r.action in ("deny", "blocked"):
                a["blocked"] += 1
            if r.domain:
                domains[r.domain] += 1
            devices[r.client_ip] += 1
            device_bytes[r.client_ip] += (r.bytes_received or 0) + (r.bytes_sent or 0)
        applications = sorted(
            ({"application": k, "hits": v["hits"], "bytes": v["bytes"], "devices": len(v["devices"]), "blocked": v["blocked"]}
             for k, v in apps.items()),
            key=lambda x: x["hits"], reverse=True,
        )
        return {
            "window_minutes": minutes,
            "records": len(window),
            "note": "proxy bytes are OBSERVED; DNS-only records carry no byte counts",
            "applications": applications[:top],
            "top_domains": [{"domain": d, "hits": n} for d, n in domains.most_common(top)],
            "top_devices": [{"ip": ip, "hits": n, "bytes": device_bytes[ip]} for ip, n in devices.most_common(top)],
        }
