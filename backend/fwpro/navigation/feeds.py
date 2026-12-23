"""Domain lists refreshed from a public source once a day (e.g. malicious sites).

A bad download must never weaken or break the network: the previous list stays unless the new one
looks complete, and the change is applied with automatic rollback. Changes the administrator has
not applied yet are never applied here: the update waits for them.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterable
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from fwpro.agent.client import AgentClient, AgentUnavailable
from fwpro.backup import versions
from fwpro.backup.builder import build_desired_state
from fwpro.core.events import Event, Severity
from fwpro.database import settings as settings_repo
from fwpro.database.models import ConfigVersion, DomainListRow
from fwpro.proxy.squid import minimal_domains
from fwpro.state.models import DomainList, normalize_domain

log = logging.getLogger(__name__)

EVERY = timedelta(hours=24)
RETRY = timedelta(hours=1)
CONFIRM_S = 180
MAX_BYTES = 30_000_000
MIN_DOMAINS = 1000
ALLOW_LIST = "permitidos"  # domains of this list are never taken from a feed
ACTOR = versions.Actor("actualizacion-diaria")

# A mistake in a public list must not cut these off (nor a parent of them, such as `com`).
PROTECTED = (
    "google.com", "www.google.com", "drive.google.com", "gmail.com", "googleapis.com", "gstatic.com", "youtube.com", "github.com",
    "raw.githubusercontent.com", "microsoft.com", "windowsupdate.com", "office.com", "live.com", "apple.com", "icloud.com",
    "whatsapp.com", "whatsapp.net", "cloudflare.com", "akamaitechnologies.com", "amazonaws.com", "cloudfront.net",
    "wikipedia.org", "debian.org", "ubuntu.com", "clamav.net", "emergingthreats.net",
)


class FeedError(Exception):
    """Reason shown to the administrator."""


def parse_domain_text(text: str) -> tuple[list[str], int]:
    """Accept one domain per line, `#` comments, hosts-file lines (`0.0.0.0 ads.example`) and
    adblock-style `||domain^`. Returns (valid domains, number of rejected lines)."""
    domains, rejected = [], 0
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        token = line.split()[-1]
        if token.startswith("||"):
            token = token[2:].rstrip("^")
        try:
            domains.append(normalize_domain(token))
        except ValueError:
            rejected += 1
    return list(dict.fromkeys(domains)), rejected


def _with_parents(domain: str) -> list[str]:
    labels = domain.split(".")
    return [".".join(labels[i:]) for i in range(len(labels))]


def without_allowed(domains: Iterable[str], allowed: Iterable[str]) -> list[str]:
    """Drop what would block a protected or allowed domain; an allowed domain also frees its subdomains."""
    allowed = set(allowed)
    parents = {p for d in (*PROTECTED, *allowed) for p in _with_parents(d)}
    return [d for d in domains if d not in parents and not any(p in allowed for p in _with_parents(d))]


def fetch(url: str) -> str:
    if not url.startswith("https://"):
        raise FeedError("la dirección de la lista tiene que empezar por https://")
    limit = time.monotonic() + 120
    data = bytearray()
    try:
        with httpx.stream("GET", url, timeout=20) as r:
            if r.status_code != 200:
                raise FeedError(f"el sitio de la lista respondió {r.status_code}")
            for chunk in r.iter_bytes():
                data += chunk
                if len(data) > MAX_BYTES or time.monotonic() > limit:
                    raise FeedError("la descarga es demasiado grande o lenta")
    except httpx.HTTPError as exc:
        raise FeedError(f"no se pudo descargar la lista ({type(exc).__name__})") from exc
    return data.decode("utf-8", "replace")


def read_feed(text: str, allowed: Iterable[str], previous: int) -> list[str]:
    domains, rejected = parse_domain_text(text)
    if len(domains) < max(MIN_DOMAINS, previous // 2) or rejected > len(domains) // 20:
        raise FeedError(f"la lista descargada parece dañada ({len(domains)} dominios, {rejected} líneas no válidas)")
    return minimal_domains(without_allowed(domains, allowed))


def load(session: Session) -> dict[str, dict]:
    return dict(settings_repo.get_raw(session, settings_repo.DOMAIN_FEEDS) or {})


def _save(session: Session, name: str, **values) -> None:
    feeds = load(session)
    feeds[name] = {**feeds[name], **values}
    settings_repo.put_raw(session, settings_repo.DOMAIN_FEEDS, feeds)
    session.commit()


def _rows(session: Session) -> dict[str, DomainListRow]:
    return {r.spec["name"]: r for r in session.scalars(select(DomainListRow))}


def _allowed(rows: dict[str, DomainListRow]) -> list[str]:
    return rows[ALLOW_LIST].spec.get("domains", []) if ALLOW_LIST in rows else []


class FeedUpdater:
    def __init__(self, session_factory: sessionmaker[Session], agent: AgentClient, publish: Callable[[Event], None],
                 fetcher: Callable[[str], str] = fetch, clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc)) -> None:
        self.session_factory, self.agent, self.publish = session_factory, agent, publish
        self.fetcher, self.clock = fetcher, clock

    def tick(self) -> None:
        with self.session_factory() as s:
            for name, feed in load(s).items():
                rows = _rows(s)
                if name in rows and self._due(feed, rows[name], _allowed(rows)):
                    self._update(s, name, feed, rows)

    def _due(self, feed: dict, row: DomainListRow, allowed: list[str]) -> bool:
        def since(key: str) -> timedelta:
            return self.clock() - datetime.fromisoformat(feed[key]) if feed.get(key) else timedelta.max

        if feed.get("error"):
            return since("attempt_at") >= RETRY
        current = row.spec.get("domains", [])
        # a new exception should not wait until tomorrow
        return since("updated_at") >= EVERY or bool(allowed) and len(without_allowed(current, allowed)) < len(current)

    def _update(self, s: Session, name: str, feed: dict, rows: dict[str, DomainListRow]) -> None:
        now = self.clock().isoformat()
        row = rows[name]
        try:
            before = row.spec
            old = before.get("domains", [])
            domains = read_feed(self.fetcher(feed["url"]), _allowed(rows), len(old))
            if set(domains) != set(old):
                self._apply(s, name, row, before, domains)
        except Exception as exc:  # noqa: BLE001 - one broken feed must not stop the others
            s.rollback()
            if not isinstance(exc, FeedError):
                log.exception("domain feed %s failed", name)
            reason = str(exc)[:300] or type(exc).__name__
            _save(s, name, attempt_at=now, error=reason)
            if not feed.get("error"):  # once per outage, not every hour
                self.publish(Event(type="domain_list.update_failed", severity=Severity.WARNING, source="api",
                                   description=f"No se pudo actualizar la lista {name}: {reason}. Se mantiene la anterior."))
            return
        _save(s, name, attempt_at=now, updated_at=now, error=None)
        log.info("domain feed %s: %d domains", name, len(domains))

    def _nothing_pending(self, s: Session) -> bool:
        applied = s.scalar(select(ConfigVersion).where(ConfigVersion.status == "applied").order_by(ConfigVersion.version.desc()).limit(1))
        status = self.agent.status()
        return (applied is not None and applied.sha256 == build_desired_state(s).content_hash()
                and status.get("version") == applied.version and not status.get("pending_confirmation"))

    def _apply(self, s: Session, name: str, row: DomainListRow, before: dict, domains: list[str]) -> None:
        try:
            if not self._nothing_pending(s):
                raise FeedError("hay cambios sin aplicar o sin confirmar en el panel; aplícalos primero")
        except AgentUnavailable as exc:
            raise FeedError("el firewall no responde") from exc
        row.spec = DomainList.model_validate({**before, "domains": domains}).model_dump(mode="json")
        s.flush()
        version = None
        try:
            version = versions.apply_current(s, self.agent, ACTOR, comment=f"Lista {name}: {len(domains)} dominios",
                                             confirm_timeout_s=CONFIRM_S)
            if version.status != "applied":
                raise FeedError(f"no se pudo aplicar: {(version.result or {}).get('error')}")
            if not self.agent.nettool("connection", {"interface": None}).get("ok"):
                raise FeedError("sin Internet después de aplicar la lista")
            self.agent.confirm()
        except Exception:
            s.rollback()
            if version is not None and version.status == "applied":
                try:
                    self.agent.rollback()
                except (AgentUnavailable, ValueError):
                    log.warning("rollback request failed; the agent reverts on its own after %d s", CONFIRM_S)
                version.status = "rolled_back"
            row.spec = before
            s.commit()
            raise
